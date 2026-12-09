//! Portable overlay against an explicitly sealed, immutable rootfs. Never use
//! the mutable `/proc/self/vfs_diff` watermark as an image boundary.
use super::*;
use crate::snapshot_image::{MAX_BLOB, MAX_PATH, MAX_RECORDS};
use sha2::{Digest, Sha256};

// A sealed compiler/source root has more names than the largest permitted
// tenant delta. Bound its authenticated membership separately, on both ends.
const MAX_BASE_NAMES: usize = 1 << 17;

// VFD3/4 store sorted five-byte SHA-256 path prefixes. These are only
// projection hints: collisions can reject a transfer, never authenticate one.
// The complete projected typed tree must still match the full base_key.
const COMPACT_THRESHOLD: usize = 4096;
fn name_hint(p: &str) -> [u8; 5] {
    let digest = Sha256::digest(p.as_bytes());
    [digest[0], digest[1], digest[2], digest[3], digest[4]]
}

const BAD: VfsError = VfsError::InvalidPath;
const LIMIT: VfsError = VfsError::QuotaExceeded;

// Every path is nonempty with a u16 length. Also leave space for mandatory
// table counts following this one. Division avoids count * width overflow.
fn table_preflight(
    count: usize,
    remaining: usize,
    row: usize,
    tail: usize,
) -> Result<(), VfsError> {
    if remaining
        .checked_sub(tail)
        .is_some_and(|n| count <= n / row)
    {
        Ok(())
    } else {
        Err(BAD)
    }
}

#[cfg(kani)]
#[kani::proof]
fn prove_portable_vfs_table_preflight() {
    let count: usize = kani::any();
    let remaining: usize = kani::any();
    for (row, tail) in [(3, 8), (5, 8), (3, 4), (10, 0)] {
        let required = count as u128 * row as u128 + tail as u128;
        assert_eq!(
            table_preflight(count, remaining, row, tail).is_ok(),
            required <= remaining as u128
        );
    }
}

fn path_ok(p: &str) -> bool {
    p == "/"
        || (p.starts_with('/')
            && p.len() <= MAX_PATH
            && !p.contains('\0')
            && p[1..]
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != ".." && c.len() <= NAME_MAX))
}

// Hash typed, length-delimited names, metadata and content, not addresses,
// insertion order, lazy device LBAs or the representation of merged layers.
fn base_key(base: &VfsLayer) -> Result<[u8; 32], VfsError> {
    if base.index.len() > MAX_BASE_NAMES {
        return Err(LIMIT);
    }
    let mut leaves = Vec::<[u8; 32]>::new();
    leaves
        .try_reserve_exact(base.index.len())
        .map_err(|_| LIMIT)?;
    let mut valid = true;
    base.index.for_each(|p, e| {
        let mut h = Sha256::new();
        h.update((p.len() as u64).to_le_bytes());
        h.update(p.as_bytes());
        match e {
            OverlayEntry::File(d, m) => {
                h.update([1]);
                h.update(m.to_le_bytes());
                h.update((d.len() as u64).to_le_bytes());
                for x in d.digest().0 {
                    h.update(x.to_le_bytes());
                }
            }
            OverlayEntry::Lazy(d, m) => {
                h.update([1]);
                h.update(m.to_le_bytes());
                h.update(d.size.to_le_bytes());
                h.update(d.sha256);
            }
            OverlayEntry::Dir(m) => {
                h.update([2]);
                h.update(m.to_le_bytes());
            }
            OverlayEntry::Symlink(s) => {
                h.update([3]);
                h.update(s.as_ref());
            }
            _ => {
                valid = false;
                return;
            }
        }
        leaves.push(h.finalize().into());
    });
    if !valid {
        return Err(BAD);
    }
    leaves.sort_unstable();
    let mut h = Sha256::new();
    for leaf in leaves {
        h.update(leaf)
    }
    Ok(h.finalize().into())
}

impl VfsSnapshot {
    /// Encode backing namespace changes, including closed files. Live socket
    /// ids and inode identities without a stable origin path fail closed.
    /// Open descriptions (including orphan data) belong to the FD codec.
    pub fn encode_portable_delta(&self) -> Result<Vec<u8>, VfsError> {
        if self.custom_namespace || self.open.opens.values().any(|o| o.linkable) {
            return Err(BAD);
        }
        let base = self.portable_base.as_ref().ok_or(BAD)?;
        let mut records = BTreeMap::new();
        let mut layer = self.layer.as_ref().ok_or(BAD)?;
        let mut budget = MAX_RECORDS;
        while !Arc::ptr_eq(layer, base) {
            budget = budget
                .checked_sub(layer.entries.len().max(1))
                .ok_or(LIMIT)?;
            for (p, e) in &layer.entries {
                if !path_ok(p) {
                    return Err(BAD);
                }
                records.entry(p.as_str()).or_insert(e);
            }
            layer = layer.parent.as_ref().ok_or(BAD)?;
        }
        records.retain(|p, e| !matches!(e, OverlayEntry::Whiteout) || base.index.get(p).is_some());
        // VFD2 encodes each additional name as a direct reference to the
        // original, still-visible path. Its hash reproduces the source inode
        // without importing numbers from the global fresh-inode allocator.
        if self.inos.by_path.len() > MAX_RECORDS {
            return Err(LIMIT);
        }
        let index = &self.layer.as_ref().ok_or(BAD)?.index;
        let mut aliases = BTreeMap::new();
        let mut grouped = 0;
        for (&ino, names) in &self.inos.names {
            let mut anchors = names.iter().filter(|p| path_ino(p) == ino);
            let anchor = anchors.next().ok_or(BAD)?;
            if anchors.next().is_some() || names.len() < 2 {
                return Err(BAD);
            }
            let primary = index.get(anchor).ok_or(BAD)?;
            for p in names {
                if !path_ok(p) || self.inos.by_path.get(p) != Some(&ino) {
                    return Err(BAD);
                }
                match (primary, index.get(p)) {
                    (OverlayEntry::File(x, m), Some(OverlayEntry::File(y, n)))
                        if m == n && Arc::ptr_eq(x, y) =>
                    {
                        ()
                    }
                    (OverlayEntry::Lazy(x, m), Some(OverlayEntry::Lazy(y, n)))
                        if m == n && Arc::ptr_eq(x, y) =>
                    {
                        ()
                    }
                    _ => return Err(BAD),
                }
                grouped += 1;
                if p != anchor {
                    if !records.contains_key(p.as_str()) {
                        return Err(BAD);
                    }
                    aliases.insert(p.as_str(), anchor.as_str());
                }
            }
        }
        let mut out = Vec::new();
        let compact = base.index.len() >= COMPACT_THRESHOLD;
        out.extend_from_slice(match (compact, aliases.is_empty()) {
            (false, true) => b"VFD1",
            (false, false) => b"VFD2",
            (true, true) => b"VFD3",
            (true, false) => b"VFD4",
        });
        out.extend_from_slice(&base_key(base)?);
        // Source base membership is authenticated too. A destination may
        // have additional rootfs files (notably its transfer image), but
        // those must not become visible to the thawed process.
        out.extend_from_slice(&(base.index.len() as u32).to_le_bytes());
        if compact {
            let mut hints = Vec::new();
            hints
                .try_reserve_exact(base.index.len())
                .map_err(|_| LIMIT)?;
            base.index.for_each(|p, _| {
                if path_ok(p) {
                    hints.push(name_hint(p));
                }
            });
            if hints.len() != base.index.len() {
                return Err(BAD);
            }
            hints.sort_unstable();
            out.try_reserve_exact(5 * hints.len()).map_err(|_| LIMIT)?;
            for hint in hints {
                out.extend_from_slice(&hint);
            }
        } else {
            let mut paths = Vec::new();
            let mut size = 0usize;
            base.index.for_each(|p, _| {
                size = size.saturating_add(2 + p.len());
                if size <= MAX_BLOB && path_ok(p) {
                    paths.push(p.to_string())
                }
            });
            if paths.len() != base.index.len() || size > MAX_BLOB - 48 {
                return Err(LIMIT);
            }
            paths.sort_unstable();
            for p in paths {
                out.extend_from_slice(&(p.len() as u16).to_le_bytes());
                out.extend_from_slice(p.as_bytes());
            }
        }
        // No live name's st_ino may silently change. Absent names left
        // behind by unlinked open files retain a fresh, reserved identity.
        if self.inos.by_path.len() > MAX_RECORDS {
            return Err(LIMIT);
        }
        out.extend_from_slice(&((self.inos.by_path.len() - grouped) as u32).to_le_bytes());
        for (p, ino) in &self.inos.by_path {
            if self.inos.names.get(ino).is_some_and(|ns| ns.contains(p)) {
                continue;
            }
            if !path_ok(p)
                || ino & 1 != 0
                || self.layer.as_ref().and_then(|l| l.index.get(p)).is_some()
            {
                return Err(BAD);
            }
            if p.len() + 6 > MAX_BLOB - out.len() {
                return Err(LIMIT);
            }
            out.extend_from_slice(&(p.len() as u16).to_le_bytes());
            out.extend_from_slice(p.as_bytes());
        }
        out.extend_from_slice(&(records.len() as u32).to_le_bytes());
        for (p, e) in records {
            let alias = aliases.get(p);
            let (tag, mode, n) = if let Some(anchor) = alias {
                (5, 0, anchor.len())
            } else {
                match e {
                    OverlayEntry::File(d, m) if matches!(base.index.get(p),Some(OverlayEntry::File(b,_)) if Arc::ptr_eq(d,b)) => {
                        (4, *m, 0)
                    }
                    OverlayEntry::Lazy(d, m) if matches!(base.index.get(p),Some(OverlayEntry::Lazy(b,_)) if b.size==d.size && b.sha256==d.sha256) => {
                        (4, *m, 0)
                    }
                    OverlayEntry::File(d, m) => (1, *m, d.len()),
                    OverlayEntry::Dir(m) => (2, *m, 0),
                    OverlayEntry::Symlink(s) if s.len() <= MAX_PATH && !s.contains(&0) => {
                        (3, 0, s.len())
                    }
                    OverlayEntry::Whiteout => (0, 0, 0),
                    _ => return Err(BAD),
                }
            };
            if mode & !0o7777 != 0 {
                return Err(BAD);
            }
            let size = (9 + p.len()).checked_add(n).ok_or(LIMIT)?;
            if size > MAX_BLOB - out.len() {
                return Err(LIMIT);
            }
            out.try_reserve(size).map_err(|_| LIMIT)?;
            out.extend_from_slice(&(p.len() as u16).to_le_bytes());
            out.extend_from_slice(p.as_bytes());
            out.push(tag);
            out.extend_from_slice(&mode.to_le_bytes());
            out.extend_from_slice(&(n as u32).to_le_bytes());
            if let Some(anchor) = alias {
                out.extend_from_slice(anchor.as_bytes());
                continue;
            }
            match e {
                OverlayEntry::File(d, _) if tag == 1 => {
                    for i in 0..d.page_count() {
                        out.extend_from_slice(d.page(i));
                    }
                }
                OverlayEntry::Symlink(s) => out.extend_from_slice(s),
                _ => (),
            }
        }
        Ok(out)
    }
}

fn take<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a [u8], VfsError> {
    let (a, b) = r.split_at_checked(n).ok_or(BAD)?;
    *r = b;
    Ok(a)
}
fn number<const N: usize>(r: &mut &[u8]) -> Result<[u8; N], VfsError> {
    take(r, N)?.try_into().map_err(|_| BAD)
}
fn path_len(r: &mut &[u8]) -> Result<usize, VfsError> {
    let n = u16::from_le_bytes(number(r)?) as usize;
    if n == 0 || n > MAX_PATH {
        return Err(BAD);
    }
    Ok(n)
}
fn read_path<'a>(r: &mut &'a [u8]) -> Result<&'a str, VfsError> {
    let n = path_len(r)?;
    path_payload(r, n)
}

// Hardlink anchors use a u32 payload length, unlike u16 record names.
fn path_payload<'a>(r: &mut &'a [u8], n: usize) -> Result<&'a str, VfsError> {
    if !(1..=MAX_PATH).contains(&n) {
        return Err(BAD);
    }
    let p = core::str::from_utf8(take(r, n)?).map_err(|_| BAD)?;
    if !path_ok(p) {
        return Err(BAD);
    }
    Ok(p)
}

#[cfg(kani)]
#[kani::proof]
fn prove_portable_path_length_rejected_before_payload() {
    let n: u16 = kani::any();
    let header = n.to_le_bytes();
    let bytes = [header[0], header[1], 99];
    let mut remaining = bytes.as_slice();
    let expected = usize::from(n);
    assert_eq!(
        path_len(&mut remaining),
        if (1..=MAX_PATH).contains(&expected) {
            Ok(expected)
        } else {
            Err(BAD)
        }
    );
    assert_eq!(remaining, &[99]);
}

impl CowVfs {
    /// Old images carry no base manifest. Resolve their named files against
    /// a writeback-consistent private caller view. Import only their own FDs.
    pub fn legacy_import_target(&mut self) -> Result<Self, VfsError> {
        let snap = self.try_snapshot().ok_or(VfsError::Io)?.without_open();
        let private = self.fork_from(&snap);
        let u = self.usage();
        let mut s = private.inner.lock();
        s.max_delta_bytes = u.max_bytes.saturating_sub(u.bytes);
        s.max_inodes = u.max_inodes.saturating_sub(u.inodes);
        drop(s);
        Ok(private)
    }
    /// Host rootfs loader only. The initial builtins are already sealed.
    pub fn seal_portable_base(&mut self) -> Result<(), VfsError> {
        let mut s = self.inner.lock();
        if self.mounts.is_some()
            || self.userns.is_some()
            || !s.inos.by_path.is_empty()
            || !s.inos.names.is_empty()
            || !s.open.opens.is_empty()
        {
            return Err(BAD);
        }
        s.portable_base = s.snapshot().layer;
        Ok(())
    }
    /// Import into the trusted rootfs, not an attacker's live namespace or
    /// their mutable diff baseline. Reserve at most the source's headroom.
    pub fn portable_import_target(&self) -> Self {
        let s = self.inner.lock();
        let mut t = VfsState::new(s.max_delta_bytes.saturating_sub(s.delta_bytes));
        t.retention = s.retention.clone();
        t.max_inodes = s.max_inodes.saturating_sub(s.inodes());
        t.base = s.portable_base.clone();
        t.portable_base = t.base.clone();
        t.links = s.links;
        t.reset_diff_baseline();
        let mut v = Self::wrap(t);
        v.mounts = self.mounts.clone();
        v.userns = self.userns.clone();
        v
    }
    /// Apply only to a fresh private target. Validate the complete tree and
    /// all budgets before publishing any names. Never follow imported links.
    pub fn apply_portable_delta(&mut self, r: &[u8]) -> Result<(), VfsError> {
        self.apply_portable_delta_with(r, fresh_ino)
    }

    fn apply_portable_delta_with(
        &mut self,
        mut r: &[u8],
        mut issue_ino: impl FnMut() -> u64,
    ) -> Result<(), VfsError> {
        if r.len() > MAX_BLOB
            || self.mounts.is_some()
            || self.userns.is_some()
            || Arc::strong_count(&self.inner) != 1
        {
            return Err(BAD);
        }
        let mut s = self.inner.lock();
        let base = s.portable_base.as_ref().ok_or(BAD)?;
        if !s.base.as_ref().is_some_and(|b| Arc::ptr_eq(b, base))
            || !s.overlay.is_empty()
            || !s.open.opens.is_empty()
            || s.inodes() != 0
        {
            return Err(BAD);
        }
        let (v2, compact) = match take(&mut r, 4)? {
            b"VFD1" => (false, false),
            b"VFD2" => (true, false),
            b"VFD3" => (false, true),
            b"VFD4" => (true, true),
            _ => return Err(BAD),
        };
        let expected = take(&mut r, 32)?;
        let n = u32::from_le_bytes(number(&mut r)?) as usize;
        if n > MAX_BASE_NAMES || base.index.len() > MAX_BASE_NAMES {
            return Err(LIMIT);
        }
        if n > base.index.len() {
            return Err(BAD);
        }
        table_preflight(n, r.len(), if compact { 5 } else { 3 }, 8)?;
        let mut names = alloc::collections::BTreeSet::new();
        let hints = if compact {
            let (hints, _) = take(&mut r, n * 5)?.as_chunks::<5>();
            if !hints.is_sorted() {
                return Err(BAD);
            }
            Some(hints)
        } else {
            for _ in 0..n {
                let p = read_path(&mut r)?;
                if base.index.get(p).is_none() || !names.insert(p) {
                    return Err(BAD);
                }
            }
            None
        };
        let contains = |p: &str| match hints {
            Some(hints) => hints.binary_search(&name_hint(p)).is_ok(),
            None => names.contains(p),
        };
        if !contains("/") {
            return Err(BAD);
        }
        let base = if n == base.index.len() {
            if compact {
                let mut matched = 0usize;
                base.index
                    .for_each(|p, _| matched += usize::from(contains(p)));
                if matched != n {
                    return Err(BAD);
                }
            }
            base.clone()
        } else {
            let mut index = base.index.clone();
            let mut entries = BTreeMap::new();
            base.index.for_each(|p, _| {
                if !contains(p) {
                    index.remove(p);
                    entries.insert(p.to_string(), OverlayEntry::Whiteout);
                }
            });
            Arc::new(VfsLayer {
                parent: Some(base.clone()),
                entries,
                index,
            })
        };
        if base.index.len() != n || base_key(&base)? != expected {
            return Err(BAD);
        }
        let n = u32::from_le_bytes(number(&mut r)?) as usize;
        if n > MAX_RECORDS || n > s.max_inodes {
            return Err(LIMIT);
        }
        table_preflight(n, r.len(), 3, 4)?;
        let mut inos = InoTable::default();
        for _ in 0..n {
            let p = read_path(&mut r)?;
            if inos.by_path.insert(p.into(), 0).is_some() {
                return Err(BAD);
            }
        }
        let count = u32::from_le_bytes(number(&mut r)?) as usize;
        if count > MAX_RECORDS || count > s.max_inodes.saturating_sub(inos.by_path.len()) {
            return Err(LIMIT);
        }
        table_preflight(count, r.len(), 10, 0)?;
        let mut overlay = BTreeMap::new();
        let mut charges = Charges::default();
        let mut bytes = 0usize;
        let mut links = s.links;
        let mut aliases = BTreeMap::new();
        let mut last = "";
        for _ in 0..count {
            let p = read_path(&mut r)?;
            if p <= last {
                return Err(BAD);
            }
            last = p;
            let [tag] = number(&mut r)?;
            let mode = u16::from_le_bytes(number(&mut r)?);
            let n = u32::from_le_bytes(number(&mut r)?) as usize;
            if mode & !0o7777 != 0 || (p == "/" && tag != 2) {
                return Err(BAD);
            }
            if tag == 5 && v2 && mode == 0 {
                let anchor = path_payload(&mut r, n)?;
                if anchor == p {
                    return Err(BAD);
                }
                aliases.insert(p, anchor);
                charges.insert(p.into(), 0);
                continue;
            }
            let data = take(&mut r, n)?;
            if tag != 0 {
                bytes = bytes
                    .checked_add(n)
                    .filter(|n| *n <= s.max_delta_bytes)
                    .ok_or(LIMIT)?;
                if charges.len() >= s.max_inodes {
                    return Err(LIMIT);
                }
                charges.insert(p.into(), n);
            }
            let entry = match tag {
                0 if mode == 0 && n == 0 && base.index.get(p).is_some() => OverlayEntry::Whiteout,
                1 => OverlayEntry::File(Arc::new(FileData::from_bytes(data).ok_or(LIMIT)?), mode),
                2 if n == 0 => OverlayEntry::Dir(mode),
                4 if n == 0 => match base.index.get(p) {
                    Some(OverlayEntry::File(b, _)) => OverlayEntry::File(b.clone(), mode),
                    Some(OverlayEntry::Lazy(b, _)) => OverlayEntry::Lazy(b.clone(), mode),
                    _ => return Err(BAD),
                },
                3 if mode == 0 && n <= MAX_PATH && !data.contains(&0) => {
                    links = true;
                    OverlayEntry::Symlink(LinkTarget::new(&s.retention, data)?)
                }
                _ => return Err(BAD),
            };
            overlay.insert(p.to_string(), entry);
        }
        if !r.is_empty() {
            return Err(BAD);
        }
        // Check immediate parents in the final merged view, including all
        // inherited children of a directory the delta may have replaced.
        let parent_ok = |p: &str| {
            if p == "/" {
                return true;
            }
            let Some((parent, _)) = p.rsplit_once('/') else {
                return false;
            };
            let parent = if parent.is_empty() { "/" } else { parent };
            !aliases.contains_key(parent)
                && matches!(
                    overlay.get(parent).or_else(|| base.index.get(parent)),
                    Some(OverlayEntry::Dir(_))
                )
        };
        if overlay
            .iter()
            .any(|(p, e)| !matches!(e, OverlayEntry::Whiteout) && !parent_ok(p))
        {
            return Err(BAD);
        }
        let mut ok = true;
        base.index.for_each(|p, _| {
            if !overlay.contains_key(p) && !parent_ok(p) {
                ok = false
            }
        });
        if !ok {
            return Err(BAD);
        }
        for p in inos.by_path.keys() {
            if !matches!(
                overlay.get(p).or_else(|| base.index.get(p)),
                None | Some(OverlayEntry::Whiteout)
            ) {
                return Err(BAD);
            }
        }
        // Alias records are resolved directly, never through other aliases,
        // symlinks, or walking user paths. Check inode hash collisions too.
        if v2 && aliases.is_empty() {
            return Err(BAD);
        }
        for (&p, &anchor) in &aliases {
            if aliases.contains_key(anchor) || inos.by_path.contains_key(p) || !parent_ok(p) {
                return Err(BAD);
            }
            let entry = overlay.get(anchor).or_else(|| base.index.get(anchor));
            if !matches!(entry, Some(OverlayEntry::File(..) | OverlayEntry::Lazy(..))) {
                return Err(BAD);
            }
            let ino = path_ino(anchor);
            let ns = inos.names.entry(ino).or_default();
            if !ns.is_empty() && !ns.contains(anchor) {
                return Err(BAD);
            }
            ns.insert(anchor.into());
            ns.insert(p.into());
            inos.by_path.insert(anchor.into(), ino);
            inos.by_path.insert(p.into(), ino);
        }
        if inos.by_path.len() > MAX_RECORDS {
            return Err(LIMIT);
        }
        if v2 {
            let collision =
                |p: &str| !inos.by_path.contains_key(p) && inos.names.contains_key(&path_ino(p));
            let mut bad = overlay.keys().any(|p| collision(p));
            base.index.for_each(|p, _| bad |= collision(p));
            if bad {
                return Err(BAD);
            }
        }
        for (p, anchor) in aliases {
            let entry = overlay
                .get(anchor)
                .or_else(|| base.index.get(anchor))
                .ok_or(BAD)?
                .clone();
            overlay.insert(p.into(), entry);
        }
        // Only orphan reservations still have zero here. Alias inode hashes
        // are always odd. Do not consume global identities for rejected images.
        for ino in inos.by_path.values_mut() {
            if *ino == 0 {
                *ino = issue_ino();
            }
        }
        s.base = Some(base.clone());
        s.portable_base = Some(base);
        s.reset_diff_baseline();
        s.inos = Arc::new(inos);
        s.overlay = overlay;
        s.charges = charges;
        s.delta_bytes = bytes;
        s.links = links;
        self.links.store(links, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_portable_path_leaves_payload_unconsumed() {
        let mut bytes = [b'x'; MAX_PATH + 3];
        bytes[..2].copy_from_slice(&((MAX_PATH + 1) as u16).to_le_bytes());
        let mut remaining = bytes.as_slice();
        assert_eq!(read_path(&mut remaining), Err(BAD));
        assert_eq!(remaining, &bytes[2..]);
    }

    #[test]
    fn portable_anchor_rejects_oversize_before_utf8_and_consumes_exact_valid_name() {
        let bytes = [b'x'; MAX_PATH + 1];
        let mut remaining = bytes.as_slice();
        assert_eq!(path_payload(&mut remaining, bytes.len()), Err(BAD));
        assert_eq!(remaining.len(), bytes.len());
        let mut remaining = b"/d/file!".as_slice();
        assert_eq!(path_payload(&mut remaining, 7), Ok("/d/file"));
        assert_eq!(remaining, b"!");
    }

    fn base(extra: bool, tracked: &[u8]) -> CowVfs {
        let mut v = CowVfs::new(1 << 20);
        v.write_file("/workspace", "tracked", tracked).unwrap();
        v.write_file("/workspace", "gone", b"remove").unwrap();
        if extra {
            v.write_file("/tmp", "transfer.img", b"host only").unwrap()
        }
        v.seal_portable_base().unwrap();
        v
    }
    #[test]
    fn compact_matching_names_do_not_authorize_different_base_bytes() {
        let mut base = CowVfs::new(1 << 20);
        base.set_max_inodes(COMPACT_THRESHOLD + 32);
        for i in 0..COMPACT_THRESHOLD {
            base.mkdir_mode("/workspace", &alloc::format!("dir{i}"), 0o755)
                .unwrap();
        }
        base.write_file("/workspace", "base-file", b"alpha")
            .unwrap();
        base.seal_portable_base().unwrap();
        let mut source = base.fork();
        source
            .write_file("/workspace", "private", b"delta")
            .unwrap();
        let image = source.snapshot().encode_portable_delta().unwrap();
        assert_eq!(&image[..4], b"VFD3");

        // Same names, modes and file lengths. Only the trusted base bytes differ.
        base.write_file("/workspace", "base-file", b"bravo")
            .unwrap();
        base.seal_portable_base().unwrap();
        let mut receiver = base.portable_import_target();
        assert_eq!(receiver.apply_portable_delta(&image), Err(BAD));
        assert_eq!(
            receiver
                .read_file("/workspace", "base-file")
                .unwrap()
                .to_vec(),
            b"bravo"
        );
        assert!(receiver.read_file("/workspace", "private").is_err());
    }

    #[test]
    fn portable_large_immutable_source_tree_preserves_private_delta_limits() {
        let mut source = CowVfs::new(1 << 20);
        source.set_max_inodes(80_000);
        for i in 0..70_000 {
            source
                .mkdir_mode("/workspace", &alloc::format!("src{i}"), 0o755)
                .unwrap();
        }
        source.seal_portable_base().unwrap();
        let mut live = source.fork();
        live.write_file("/workspace", "private", b"changed")
            .unwrap();
        let image = live.snapshot().encode_portable_delta().unwrap();
        assert_eq!(&image[..4], b"VFD3");
        assert!(image.len() < 360_000);
        source
            .write_file("/tmp", "transfer.img", b"host only")
            .unwrap();
        source.seal_portable_base().unwrap();
        let mut dst = source.portable_import_target();
        let mut forged = image.clone();
        forged[4] ^= 1;
        assert_eq!(dst.apply_portable_delta(&forged), Err(BAD));
        dst.set_max_inodes(0);
        assert_eq!(dst.apply_portable_delta(&image), Err(LIMIT));
        assert!(dst.read_file("/workspace", "private").is_err());
        dst.set_max_inodes(1);
        dst.apply_portable_delta(&image).unwrap();
        assert!(dst.is_dir("/workspace", "src69999"));
        assert!(dst.read_file("/tmp", "transfer.img").is_err());
        assert_eq!(
            dst.read_file("/workspace", "private").unwrap().to_vec(),
            b"changed"
        );
        assert!(source.read_file("/workspace", "private").is_err());
    }

    #[test]
    fn portable_frozen_named_delta_and_projected_base() {
        let mut v = base(false, b"source").fork();
        v.unlink("/workspace", "gone").unwrap();
        v.write_file_mode("/workspace", "tracked", b"dirty\0bytes", 0o751)
            .unwrap();
        v.reset_diff_baseline();
        v.mkdir_mode("/workspace", "dir", 0o710).unwrap();
        v.write_file("/workspace/dir", "loose", b"untracked")
            .unwrap();
        v.symlink(b"dir/loose", "/workspace", "link").unwrap();
        let snap = v.snapshot();
        v.write_file("/workspace", "tracked", b"after").unwrap();
        let bytes = snap.encode_portable_delta().unwrap();
        let importer = base(true, b"source");
        let mut target = importer.portable_import_target();
        target.apply_portable_delta(&bytes).unwrap();
        assert_eq!(
            target.read_file("/workspace", "tracked").unwrap().to_vec(),
            b"dirty\0bytes"
        );
        assert_eq!(target.file_mode("/workspace", "tracked"), Ok(0o751));
        assert_eq!(
            target.read_file("/workspace", "link").unwrap().to_vec(),
            b"untracked"
        );
        assert!(target.read_file("/workspace", "gone").is_err());
        assert!(target.read_file("/tmp", "transfer.img").is_err());
        assert!(importer.read_file("/tmp", "transfer.img").is_ok());
        assert_eq!(
            importer
                .read_file("/workspace", "tracked")
                .unwrap()
                .to_vec(),
            b"source"
        );
        assert_eq!(target.snapshot().encode_portable_delta().unwrap(), bytes);
        assert!(
            base(true, b"different")
                .portable_import_target()
                .apply_portable_delta(&bytes)
                .is_err()
        );
    }

    #[test]
    fn private_symlink_restore_refunds_partial_import_with_retained_reader() {
        let mut source = CowVfs::new(4);
        source.symlink(b"ab", "/tmp", "a").unwrap();
        source.symlink(b"cd", "/tmp", "b").unwrap();
        let image = source.snapshot().encode_portable_delta().unwrap();

        let mut importer = CowVfs::new(4);
        importer.symlink(b"xy", "/tmp", "old").unwrap();
        let reader = importer.readlink("/tmp", "old").unwrap();
        importer.unlink("/tmp", "old").unwrap();
        let origin = importer.inner.lock().retention.clone();
        let mut target = importer.portable_import_target();
        // Both records fit the logical quota, but only the first fits the
        // physical quota while the unlinked target still has a reader.
        for _ in 0..2 {
            assert_eq!(
                target.apply_portable_delta(&image),
                Err(VfsError::QuotaExceeded)
            );
            assert_eq!((target.usage().bytes, target.usage().inodes), (0, 0));
            for name in ["a", "b"] {
                assert_eq!(target.readlink("/tmp", name), Err(VfsError::NotFound));
            }
            assert_eq!(&*reader, b"xy");
            assert_eq!(origin.used(), (2, 2));
        }
        drop(reader);
        assert_eq!(origin.used(), (0, 0));
        target.apply_portable_delta(&image).unwrap();
        assert_eq!(&*target.readlink("/tmp", "a").unwrap(), b"ab");
        assert_eq!(&*target.readlink("/tmp", "b").unwrap(), b"cd");
        assert_eq!(origin.used(), (4, 4));
        drop(target);
        assert_eq!(origin.used(), (0, 0));
    }

    #[test]
    fn portable_rejects_unsupported_and_malformed_without_partial_import() {
        let mut v = CowVfs::new(100);
        v.write_file("/tmp", "one", b"123456").unwrap();
        let bytes = v.snapshot().encode_portable_delta().unwrap();
        let mut low = CowVfs::new(8);
        low.write_file("/tmp", "held", b"use").unwrap();
        let mut t = low.portable_import_target();
        assert_eq!(t.apply_portable_delta(&bytes), Err(LIMIT));
        assert_eq!(t.usage().bytes, 0);
        let mut no_names = CowVfs::new(100);
        no_names.set_max_inodes(0);
        assert_eq!(
            no_names
                .portable_import_target()
                .apply_portable_delta(&bytes),
            Err(LIMIT)
        );
        let mut target = CowVfs::new(100).portable_import_target();
        for n in 0..bytes.len() {
            assert!(target.apply_portable_delta(&bytes[..n]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(target.apply_portable_delta(&trailing).is_err());
        let mut traversal = bytes.clone();
        let pos = traversal.windows(8).position(|x| x == b"/tmp/one").unwrap();
        traversal[pos..pos + 8].copy_from_slice(b"/../evil");
        assert!(target.apply_portable_delta(&traversal).is_err());
        assert_eq!(target.usage().inodes, 0);
        v.link("/tmp", "one", "two", false).unwrap();
        let linked = v.snapshot().encode_portable_delta().unwrap();
        assert_eq!(&linked[..4], b"VFD2");
        let mut corrupt = linked.clone();
        let end = corrupt.len();
        corrupt[end - 8..].copy_from_slice(b"/tmp/two");
        assert!(target.apply_portable_delta(&corrupt).is_err());
        target.apply_portable_delta(&linked).unwrap();
        assert_eq!(target.ino("/tmp/two"), v.ino("/tmp/one"));
        assert_eq!(target.nlink("/tmp/one"), 2);
        assert_eq!(target.snapshot().encode_portable_delta().unwrap(), linked);
        assert_eq!(target.usage().bytes, 6);
        target.write_file("/tmp", "two", b"through").unwrap();
        assert_eq!(
            target.read_file("/tmp", "one").unwrap().to_vec(),
            b"through"
        );
        let mut ns = CowVfs::new(1).unshare_mounts(false);
        assert!(ns.snapshot().encode_portable_delta().is_err());
    }

    #[test]
    fn pinning_base_directory_does_not_change_portable_workspace() {
        let mut v = CowVfs::new(100);
        let before = v.snapshot().encode_portable_delta().unwrap();
        let (_, _, _, pin, _) = v.open_rooted_pinned("/", "/proc", true).unwrap();
        let pin = pin.unwrap();
        assert_eq!(pin.ino(), path_ino("/proc"));
        assert_eq!(v.snapshot().encode_portable_delta().unwrap(), before);
        v.rmdir("/", "/proc").unwrap();
        let removed = v.snapshot().encode_portable_delta().unwrap();
        let mut target = CowVfs::new(100).portable_import_target();
        target.apply_portable_delta(&removed).unwrap();
        for fs in [&mut v, &mut target] {
            fs.write_file("/", "/proc", b"replacement").unwrap();
            assert_ne!(fs.ino("/proc"), pin.ino());
        }
    }

    #[test]
    fn portable_unlinked_open_file_has_no_visible_alias() {
        let mut v = CowVfs::new(100);
        v.write_file("/tmp", "orphan", b"data").unwrap();
        let (key, _hold) = v.open_handle("/tmp/orphan").unwrap();
        v.unlink("/tmp", "orphan").unwrap();
        let snap = v.snapshot();
        assert!(snap.orphan_payload(&key).is_some());
        let mut target = CowVfs::new(100).portable_import_target();
        let bytes = snap.encode_portable_delta().unwrap();
        let mut invalid = bytes.clone();
        invalid[..4].copy_from_slice(b"VFD2"); // alias format, but no aliases
        assert_eq!(
            target.apply_portable_delta_with(&invalid, || panic!("issued before validation")),
            Err(BAD)
        );
        let mut issued = 0;
        target
            .apply_portable_delta_with(&bytes, || {
                issued += 1;
                fresh_ino()
            })
            .unwrap();
        assert_eq!(issued, 1);
        assert!(target.read_file("/tmp", "orphan").is_err());
        target.write_file("/tmp", "orphan", b"different").unwrap();
        assert_ne!(target.ino("/tmp/orphan"), path_ino("/tmp/orphan"));
    }

    #[test]
    fn legacy_import_retains_live_view_but_only_spare_quota() {
        let mut v = CowVfs::new(8);
        v.set_max_inodes(2);
        v.write_file("/tmp", "live", b"12345").unwrap();
        let mut clone = v.legacy_import_target().unwrap();
        assert_eq!(clone.read_file("/tmp", "live").unwrap().to_vec(), b"12345");
        assert_eq!(clone.write_file("/tmp", "large", b"1234"), Err(LIMIT));
        clone.write_file("/tmp", "new", b"123").unwrap();
        assert_eq!(clone.mkdir("/tmp", "second"), Err(LIMIT));
        assert!(v.read_file("/tmp", "new").is_err());
    }

    #[test]
    fn portable_lazy_mode_copyup_reuses_verified_base_even_on_eager_importer() {
        let content = b"content";
        let mut source = CowVfs::new(100);
        let mut dest = CowVfs::new(100);
        source
            .insert_lazy(
                "/tmp/base",
                Arc::new(crate::lazyfs::LazyFile {
                    lba: 999,
                    size: content.len() as u64,
                    sha256: Sha256::digest(content).into(),
                }),
                0o640,
            )
            .unwrap();
        dest.write_file_mode("/tmp", "base", content, 0o640)
            .unwrap();
        source.seal_portable_base().unwrap();
        dest.seal_portable_base().unwrap();
        source.chmod("/tmp", "base", 0o751).unwrap();
        let bytes = source.snapshot().encode_portable_delta().unwrap();
        let mut t = dest.portable_import_target();
        t.apply_portable_delta(&bytes).unwrap();
        assert_eq!(t.usage().bytes, 0);
        assert_eq!(t.file_mode("/tmp", "base"), Ok(0o751));
        assert_eq!(t.read_file("/tmp", "base").unwrap().to_vec(), content);
    }
}
