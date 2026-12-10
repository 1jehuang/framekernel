#!/usr/bin/env bash
# Verus gate: verify every production module that carries Verus specs.
#
# Run the full gate on the mem64 cloud runner, never the laptop:
#   scripts/cloud-qemu.sh --mem64 scripts/verify-verus.sh
# For a lightweight local check, pass --roots followed by exact crate root
# paths. This checks their mutants too, but does not certify the full gate.
# (works in the stock rk-arch image: Verus and its pinned toolchain are
# downloaded once into $VERUS_CACHE, /srv/rk/verus on the runner).
#
# What is verified: crate roots crates/*/verus/*.rs. Each root may only pull
# production files in by `#[path = "../src/..."] mod x;` (checked below), so
# Verus checks the exact code rustc compiles into the kernel, never a copy.
# Production files attach specs with `cfg_attr(verus_keep_ghost, verus_spec(..))`
# and `verus! {}` blocks under `cfg(verus_keep_ghost)`: a normal build sees
# plain Rust and has no Verus dependency.
#
# Each root then has mutants (MUTANTS below) that must FAIL verification, so
# a vacuous spec or a no-op proof cannot pass the gate.
#
# Toolchain pin (update all three together; see docs/PROOF-COVERAGE.md):
VERUS_VERSION=0.2026.11.29.f823b28
VERUS_SHA256=1cb9ec46bb68674a46697f1abb50b2471eda7bd91604cc5fca616821678acb16
VERUS_RUST=1.100.0   # version.json "toolchain" of that release
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ -w /srv/rk ]]; then def_cache=/srv/rk/verus; else def_cache="$HOME/.cache/rk-verus"; fi
CACHE="${VERUS_CACHE:-$def_cache}"
VDIR="$CACHE/$VERUS_VERSION"
export RUSTUP_HOME="${VERUS_RUSTUP_HOME:-$CACHE/rustup}"
export CARGO_HOME="${VERUS_CARGO_HOME:-$CACHE/cargo}"
mkdir -p "$CACHE"

if [[ ! -x "$VDIR/verus-x86-linux/verus" ]]; then
  echo "[verus] installing $VERUS_VERSION into $VDIR"
  tmp=$(mktemp -d "$CACHE/dl.XXXXXX")
  url="https://github.com/verus-lang/verus/releases/download/release/$VERUS_VERSION/verus-$VERUS_VERSION-x86-linux.zip"
  curl -fsSL --retry 3 -o "$tmp/v.zip" "$url"
  echo "$VERUS_SHA256  $tmp/v.zip" | sha256sum -c - >/dev/null || { echo "[verus] sha256 mismatch for $url" >&2; exit 2; }
  (cd "$tmp" && python3 -c 'import zipfile,sys; zipfile.ZipFile("v.zip").extractall(".")')
  chmod +x "$tmp"/verus-x86-linux/{verus,rust_verify,z3,cargo-verus}
  rm -f "$tmp/v.zip"
  mv "$tmp" "$VDIR"
fi
if [[ ! -x "$RUSTUP_HOME/toolchains/$VERUS_RUST-x86_64-unknown-linux-gnu/bin/rustc" ]]; then
  if [[ ! -x "$CARGO_HOME/bin/rustup" ]] && ! command -v rustup >/dev/null; then
    curl -fsSL https://sh.rustup.rs | sh -s -- -y --no-modify-path --default-toolchain none >/dev/null
  fi
  RUSTUP="$(command -v rustup || echo "$CARGO_HOME/bin/rustup")"
  "$RUSTUP" toolchain install "$VERUS_RUST" --profile minimal >/dev/null
fi
VERUS="$VDIR/verus-x86-linux/verus"
"$VERUS" --version 2>&1 | grep -E 'Version|Toolchain' | sed 's/^/[verus] /'
echo "[verus] rev $(git rev-parse --short HEAD 2>/dev/null || echo '?')"

# Mutants: "root|file|python-replace-old|python-replace-new|what it breaks".
MUTANTS=(
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            let hit = p.probe(i);|            let _ = p.probe(i); let hit = p.probe(i);|K-b3 rollback re-homing probes a candidate twice (uncharged work)"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|                return Some(i);|                i += 0;|K-b3 rollback re-homing keeps probing past the first hit"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|                self.work = self.work + 1;|                self.work = self.work + 2;|K-b3 rollback ghost counter drifts from the probes made"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|{ self.bound + n }|{ self.bound + n + 1 }|K-b3 rollback bound grows past the candidate count"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            self.work += 1;|            self.work += 2;|K-b3 snapshot orphan charged twice (work exceeds bound)"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|        while k < held {|        while k + 1 < held {|K-b3 rollback outer loop skips the last held fd"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            let n = r.begin(k);|            let n = r.begin(0);|K-b3 rollback re-homes fd 0 in place of fd k"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            let n = r.begin(k);|            r.begin(k); let n = r.begin(k);|K-b3 rollback begins a held fd twice"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            let hit = self.rehome(n, r);|            let _ = self.rehome(n, r); let hit = self.rehome(n, r);|K-b3 rollback re-homes one fd twice (work past one search per fd)"
  "crates/kernel/verus/rollback_cost.rs|crates/kernel/src/rollback_cost.rs|            let hit = self.rehome(n, r);|            let hit = self.rehome(0, r);|K-b3 rollback outer loop charges no bound for an fd's candidates"
  "crates/kernel/verus/by_path.rs|crates/kernel/src/by_path.rs|            self.s.rev_del(p, o);|            let _ = o;|K-b3 rename keeps the stale reverse-index name (rollback probes a path not of this inode)"
  "crates/kernel/verus/by_path.rs|crates/kernel/src/by_path.rs|            self.s.rev_del(p, o);|            self.s.rev_del(p, ino);|K-b3 rename unlinks the reverse entry under the new inode, not the old"
  "crates/kernel/verus/by_path.rs|crates/kernel/src/by_path.rs|        self.s.rev_add(p, ino);|        let _ = ino;|K-b3 insert misses the reverse index (rollback cannot re-home a renamed fd)"
  "crates/kernel/verus/by_path.rs|crates/kernel/src/by_path.rs|            self.s.rev_add(&paths[i], n);|            let _ = n;|K-b3 reissue drops reissued names from the reverse index"
  "crates/kernel/verus/by_path.rs|crates/kernel/src/by_path.rs|            self.s.rev_add(&paths[i], n);|            self.s.rev_add(&paths[i], from);|K-b3 reissue indexes names under the retired number"
  "crates/kernel/verus/ino_names.rs|crates/kernel/src/ino_names.rs|                self.g.del(o, p);|                let _ = o;|K-b3 renumbered name stays in its old hard-link group (rollback probes a name not of this inode)"
  "crates/kernel/verus/ino_names.rs|crates/kernel/src/ino_names.rs|        self.set(a, ino);|        let _ = a;|K-b3 link adds a group member the forward map does not number ino"
  "crates/kernel/verus/ino_names.rs|crates/kernel/src/ino_names.rs|            self.g.add(ino, to);|            self.g.add(fresh, to);|K-b3 rename puts the new name in the vacated number's group"
  "crates/kernel/verus/ino_names.rs|crates/kernel/src/ino_names.rs|        self.g.drop_group(from);|        let _ = from;|K-b3 reissue keeps the retired number's hard-link group"
  "crates/kernel/verus/ino_names.rs|crates/kernel/src/ino_names.rs|        self.g.del(ino, from);|        let _ = from;|K-b3 rename keeps the old name in the inode's group when renumbered to the same number"
  "crates/kernel/verus/seal_frame.rs|crates/kernel/src/seal_frame.rs|    Some((tag_start - OWNER, tag_start))|    Some((tag_start, tag_start))|open returns the owner field as tenant body"
  "crates/kernel/verus/seal_frame.rs|crates/kernel/src/seal_frame.rs|    let tag_start = len - TAG;|    let tag_start = len - TAG + 1;|open hands one tag (key-dependent trailer) byte to the tenant"
  "crates/kernel/verus/seal_frame.rs|crates/kernel/src/seal_frame.rs|        Some(n) if n <= limit => Some(n),|        Some(n) => Some(n),|seal ignores the image size limit"
  "crates/kernel/verus/seal_frame.rs|crates/kernel/src/seal_frame.rs|    if i < body_len {|    if i <= body_len {|first owner byte labelled tenant body"
  "crates/kernel/verus/elf_check.rs|crates/kernel/src/elf_check.rs|if phentsize < 56|if phentsize < 55|ELF accepts an undersized program header"
  "crates/kernel/verus/elf_check.rs|crates/kernel/src/elf_check.rs|if (p_filesz as u64) > p_memsz {|if false {|ELF accepts a segment larger than its memory extent"
  "crates/kernel/verus/elf_check.rs|crates/kernel/src/elf_check.rs|Some(e) if e <= image_len => {}|Some(_e) => {}|ELF accepts a segment extending past the image"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|    root != 0 && kernel != 0 && root != kernel|    root != 0 && kernel != 0|kernel-root flush excludes CPUs without tenant history"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|    !slot_owned && inflight == 0|    inflight == 0|ENA releases outstanding probe slot on inconsistent zero count"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|    !slot_owned && inflight == 0|    !slot_owned|ENA accepts undrained TX ring for probe reclamation"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|    may_invalidate(r)|    true|ENA Drop frees DMA frames without a reset ack"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|Ev::ResetAck { ok: reset_ok }|Ev::ResetAck { ok: true }|ENA retirement assumes the reset was acknowledged"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|cr3 \& !0xfff == bootstrap|cr3 != kernel|bootstrap handoff displaces unrelated tenant root"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|cr3 \& !0xfff == bootstrap|cr3 == bootstrap|tagged bootstrap CR3 never adopts kernel root"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|&& lo <= page|&& true|trampoline admitted below claimed loader range"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|&& page <= hi|&& true|trampoline admitted above claimed loader range"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|        && attributes \& 0x8000_0000_0000_0000u64 == 0|        && true|runtime-tagged page admitted as trampoline"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|        && target % 4096 == 0|        && true|unaligned trampoline target admitted"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|if lo <= highest {|if lo < highest {|firmware scan skips overlap on highest occupied page"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|if lo <= b \&\& a <= hi {|if lo < b \&\& a <= hi {|firmware fallback accepts shared endpoint page"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|pages - 1 > u64::MAX / 4096 - lo|pages - 1 > u64::MAX / 4096|firmware span extends past last physical page"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|attributes \& EFI_MEMORY_RUNTIME == 0|attributes \& 0 == 0|runtime-tagged firmware descriptor admitted to allocator"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|if bytes % stride != 0 {|if false {|UEFI accepts a partial final memory descriptor"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|Phase::Absent if !require => Some(false),|Phase::Failed => Some(false),|poisoned IOMMU certifies untranslated DMA retirement"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|(Phase::Live, Ev::Submit) if s.outstanding < u32::MAX =>|(_, Ev::Submit) if s.outstanding < u32::MAX =>|retirement accepts a submission after stop"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|(Phase::Stopped, Ev::ResetAck { ok: true }) =>|(_, Ev::ResetAck { ok: true }) =>|retirement resets a device whose submission is still open"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|(Phase::Reset, Ev::Invalidate { ok: true }) =>|(_, Ev::Invalidate { ok: true }) =>|retirement invalidates before the reset ack (H1 not yet holding)"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|(Phase::Invalidated, Ev::Unpin) if s.outstanding == 0 =>|(_, Ev::Unpin) if s.outstanding == 0 =>|retirement unpins before IOMMU invalidation completed"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|            if ok { Retire { phase: Phase::Reset, outstanding: 0 } }|            if true { Retire { phase: Phase::Reset, outstanding: 0 } }|spec: reset timeout treated as acknowledged"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|            if ok { Retire { phase: Phase::Invalidated, ..s } }|            if true { Retire { phase: Phase::Invalidated, ..s } }|spec: failed invalidation treated as complete"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|        (Phase::Invalidated, Ev::Unpin) => if s.outstanding == 0 {|        (Phase::Reset, Ev::Unpin) => if s.outstanding == 0 {|spec: unpin while the IOMMU may still translate"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|            if ok { Retire { phase: Phase::Reset, outstanding: 0 } }|            if ok { Retire { phase: Phase::Reset, ..s } }|spec: reset ack leaves outstanding commands accounted live"
  "crates/hal/verus/dev_retire.rs|crates/hal/src/dev_retire.rs|    matches!(s.phase, Phase::Reset)|    matches!(s.phase, Phase::Reset \| Phase::Stopped)|NVMe drop invalidates and frees before the reset ack"
  "crates/hal/verus/dma_isolation.rs|crates/hal/src/dma_isolation.rs|    !still_translated|    true|failed map unpins a frame the device still translates"
  "crates/hal/verus/dma_isolation.rs|crates/hal/src/dma_isolation.rs|    revoked|    true|unmap unpins after a failed or foreign revocation"
  "crates/hal/verus/dma_isolation.rs|crates/hal/src/dma_isolation.rs|(!g.owner.contains_key(p) \|\| g.owner[p] == d)|true|ledger grant takes a frame owned by another domain"
  "crates/hal/verus/dma_isolation.rs|crates/hal/src/dma_isolation.rs|        owns(g, d, p) \&\& n.reach == g.reach.remove((d, p))|        n.reach == g.reach.remove((d, p))|revocation completes for a non-owning domain"
  "crates/hal/verus/dma_isolation.rs|crates/hal/src/dma_isolation.rs|            \&\& n.owner == g.owner.insert(p, d)|            \&\& true|device domain installs a leaf without the ledger grant"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|Some(_) if broadcast == Some(dst) => Route::Unreachable|Some(_) if broadcast == Some(dst) => Route::External|directed broadcast routed as unicast"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|if dst == 0xa9fea9fe {|if dst == 0xa9fea9ff {|wrong tenant metadata exclusion"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|Some(addr) if addr == dst => Route::Denied|Some(addr) if addr == dst => Route::External|tenant routes to own host NIC"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|Route::External => Err(-13),|Route::External => Ok(true),|ungranted external destination reaches the NIC"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|Route::Denied => Err(-13),|Route::Denied => Ok(true),|denied destination admitted by grant-independent path"
  "crates/kernel/verus/tenant_route.rs|crates/kernel/src/tenant_route.rs|Route::Unreachable => Err(-101),|Route::Unreachable => Err(-13),|unreachable reported as EACCES"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|    } else if owner != tenant {|    } else if false {|snapshot sealed for another tenant opens (tenant binding lost)"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|        Err(SealError::BadMac)|        Ok(())|forged snapshot tag accepted"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|    if len < TRAILER {|    if len < TAG {|open splits a trailer the image cannot hold"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|limit - len < TRAILER {|limit - len < TAG {|seal admits an image past the size limit"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|    body + le8(t) + hmac(key, le8(t) + body)|    body + le8(t) + hmac(key, body)|seal tag does not cover the owner (tenant swap undetected)"
  "crates/kernel/verus/seal_layout.rs|crates/kernel/src/seal_layout.rs|    body + le8(t) + hmac(key, le8(t) + body)|    body + key + hmac(key, le8(t) + body)|sealed image carries key bytes (secret reaches tenant file)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|let stamp = after_publish(sampled);|let stamp = after_publish(request);|late responder credits a request published after its sample"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|None // exhausted|Some(0) // exhausted|shootdown reuses generation zero on exhaustion"
  "crates/kernel/verus/vfs_errno.rs|crates/kernel/src/vfs_errno.rs|return Ok(RenameAct::Noop); // rename same inode|return Ok(RenameAct::Move); // rename same inode|rename changes two names of the same inode"
  "crates/kernel/verus/vfs_errno.rs|crates/kernel/src/vfs_errno.rs|return Err(Fail::Exist); // link dst|return Err(Fail::Perm); // link dst|link to existing destination reports the wrong errno"
  "crates/kernel/verus/vfs_errno.rs|crates/kernel/src/vfs_errno.rs|Kind::Dir => Err(Fail::IsDir),    // unlink dir|Kind::Dir => Ok(()), // unlink dir|unlink decision accepts a directory"
  "crates/kernel/verus/vfs_errno.rs|crates/kernel/src/vfs_errno.rs|Kind::Dir if nonempty => Err(Fail::NotEmpty), // rmdir nonempty|Kind::Dir if nonempty => Ok(()), // rmdir nonempty|rmdir decision accepts a nonempty directory"
  "crates/hal/verus/spinlock_plan.rs|crates/hal/src/spinlock_plan.rs|pub const ACQUIRE_NEW: bool = true;|pub const ACQUIRE_NEW: bool = false;|successful lock acquisition leaves the word available to a second holder"
  "crates/hal/verus/spinlock_plan.rs|crates/hal/src/spinlock_plan.rs|pub const INIT_VALUE: bool = false;|pub const INIT_VALUE: bool = true;|fresh spinlock appears held before any guard exists"
  "crates/kernel/verus/fd_scan.rs|crates/kernel/src/fd_scan.rs|if inspect(slots, i, &mut examined) {|let _ = inspect(slots, i, &mut examined); if inspect(slots, i, &mut examined) {|duplicate FD slot inspection violates exact scan cost"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|enabled && root != kernel { root }|enabled { root }|kernel-root shootdown skips CPUs that never record the kernel root"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|if tab.load(slot) == root {|let _ = tab.load(slot); if tab.load(slot) == root {|root PCID lookup loads a candidate twice"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|m.map_page(va)?;|let _ = m.map_page(va);|KPTI mapper reports success after a failed install"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|Some(j) => Observation::Vacant(j),|Some(_j) => Observation::Vacant(0),|root placement overwrites a different slot"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|let yes = ecx & 0x4000_0000|let yes = ecx & 0x2000_0000|RDRAND probe tests another CPUID feature"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|2 => Some(true),|2 => Some(false),|cached RDRAND capability reversed"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|Some(crystal as u64 * num as u64 / den as u64)|Some(crystal as u64 * den as u64 / num as u64)|TSC ratio inverted"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|* 1_193_182 / 11_932|* 1_193_182 / 11_933|PIT measurement uses incorrect reload count"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|p.write(0x43, 0xb0);|p.write(0x43, 0xa0);|wrong PIT mode"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|            p.write(0x61, gate);|            p.write(0x61, 0);|successful PIT measurement destroys saved gate"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|    if max_leaf >= 0x15 {|    if max_leaf > 0x15 {|skip available leaf 0x15"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|    p.release();|    // no release|PIT left acquired"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|m.map_page(va)?;|m.map_page(first)?;|later KPTI allowlist page aliases first request"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|m.map_page(va)?;|let _ = m.map_page(va)?; m.map_page(va)?;|duplicate KPTI page mapping"
  "crates/hal/verus/pe_section.rs|crates/hal/src/pe_section.rs|let image = read_word(b, o + 56);|let image = read_word(b, o + 60);|SizeOfHeaders used as SizeOfImage"
  "crates/hal/verus/pe_section.rs|crates/hal/src/pe_section.rs|let a = read_word(b, p + 12);|let a = read_word(b, p + 8);|section virtual size used as RVA"
  "crates/hal/verus/kpti_shadow.rs|crates/hal/src/kpti_shadow.rs|let src = if i < KERNEL_HALF_SLOT|let src = if i <= KERNEL_HALF_SLOT|shadow imports first kernel slot from unrestricted process root"
  "crates/hal/verus/kpti_shadow.rs|crates/hal/src/kpti_shadow.rs|while i < 512 {|while i < 511 {|shadow leaves final PML4 slot uninitialized"
  "crates/hal/verus/kpti_shadow.rs|crates/hal/src/kpti_shadow.rs|if i >= KERNEL_HALF_SLOT|if i > KERNEL_HALF_SLOT|refresh overwrites template kernel slot 256"
  "crates/hal/verus/kpti_shadow.rs|crates/hal/src/kpti_shadow.rs|(m.read(shadow, i) ^ want) & !PML4_ACCESSED == 0|m.read(shadow, i) == want|hardware accessed bit masks a real CoW fault"
  "crates/hal/verus/uart_tx.rs|crates/hal/src/uart_tx.rs|credit = emit(s, credit, 13);|credit = emit(s, credit, 10);|COM1 writes LF instead of inserting CR before LF"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|if committed { &[] } else { pages }|if committed { &[] } else { &[] }|failed protected copy forgets dirty indices"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|return Observation::Found;|return Observation::Full;|root holder missed despite an observed match"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|free = Some(i);|return Observation::Vacant(i);|free candidate skips a later stable root"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|overflow \\|\\| matches!(observe|false \\|\\| matches!(observe|overflow CPU omitted from shootdown"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|let (ok, val) = e.rdrand();|let _ = e.rdrand(); let (ok, val) = e.rdrand();|unaccounted extra entropy draw"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|return seed;|if tries == 8 { return seed; }|first valid entropy sample ignored"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|let supported = e.has_rdrand();|let _ = e.has_rdrand(); let supported = e.has_rdrand();|duplicate capability probe per entropy request"
  "crates/kernel/verus/shm_cover.rs|crates/kernel/src/shm_cover.rs|                    busy = true;|                    busy = false;|running mapper contention silently skipped"
  "crates/kernel/verus/shm_cover.rs|crates/kernel/src/shm_cover.rs|                    seen.push(r);|                    seen.push(0);|successful mapper visit records the wrong root"
  "crates/kernel/verus/shm_cover.rs|crates/kernel/src/shm_cover.rs|let outcome = visit(i, r);|let outcome = visit(0, r);|duplicate root visited using the wrong slot"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|len != 0 \&\& va >= first|va >= first|empty unaligned KPTI span authorizes its enclosing page"
  "crates/hal/verus/e1000_ring.rs|crates/hal/src/e1000_ring.rs|if n == 0 \|\| n > BUF_SIZE {|if n == 0 \|\| n >= BUF_SIZE {|TX drops a frame exactly filling one slot"
  "crates/hal/verus/e1000_ring.rs|crates/hal/src/e1000_ring.rs|len > BUF_SIZE {|len >= BUF_SIZE {|RX drops a valid frame exactly filling one slot"
  "crates/hal/verus/ipi_bucket.rs|crates/hal/src/ipi_bucket.rs|Err(v) => l = v,|Err(_v) => { k = 0; break }|IPI refill that loses the last CAS gives up (lost refill, 3c6b5c4)"
  "crates/hal/verus/ipi_bucket.rs|crates/hal/src/ipi_bucket.rs|compare_exchange(l, nl)|compare_exchange(l, now)|IPI refill claim moves last to now (partial-period remainder lost)"
  "crates/hal/verus/ipi_bucket.rs|crates/hal/src/ipi_bucket.rs|if !take(\&mut t, 1) {|if !take(\&mut t, 0) {|IPI take grants without consuming a token (quota bypass)"
  "crates/hal/verus/ipi_bucket.rs|crates/hal/src/ipi_bucket.rs|        if k != 0 {|        if false {|IPI refill claims periods and never credits them"
  "crates/hal/verus/ipi_bucket.rs|crates/hal/src/ipi_bucket.rs|credit(\&mut t, k, burst);|credit(\&mut t, k, burst); credit(\&mut t, k, burst);|IPI refill credits its claimed periods twice"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|(1 << 7);|(1 << 5);|VT-d IOTLB invalidation without read drain"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|let lo = 0x25 |let lo = 0x35 |VT-d invalidation wait raises an interrupt instead of writing status"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|(d << 8);|(d << 3);|VT-d context entry DID in the wrong field (domains alias)"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|(2 << 60);|(3 << 60);|AMD-Vi INVALIDATE_DEVTAB_ENTRY with the wrong opcode"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|0x7fff_ffff_ffff_f003;|0x7fff_ffff_ffff_f001;|AMD-Vi domain invalidation skips page-directory entries"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|(1 << 60);|(1 << 61);|AMD-Vi COMPLETION_WAIT with the wrong opcode"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|(0, DTE_BLOCKED),|(0, q0),|AMD-Vi DTE translates before quadwords 1..3 are written"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|} else if rollback_ok {|} else if true {|failed attach releases grants after a failed rollback invalidation"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|if cleared \&\& reflush_ok {|if cleared {|grant released after a failed retry invalidation"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|let r = (t + 16) \& 0xff0;|let r = t + 16;|VT-d invalidation queue tail runs off the 4 KiB queue"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|frame \| 1 \| (w << 1) // R|frame \| 1 \| 2 // R|VT-d read-only DMA grant mapped device-writable"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|frame \| 1 \| (1 << 61) \| (w << 62)|frame \| 1 \| (1 << 61) \| (1 << 62)|AMD-Vi read-only DMA grant mapped device-writable"
  "crates/hal/verus/iommu_plan.rs|crates/hal/src/iommu_plan.rs|let x = (iova >> sh) \& 0x1ff;|let x = (iova >> sh) \& 0x3ff;|IOVA table index escapes the 512-entry table"
  "crates/kernel/verus/lease_step.rs|crates/kernel/src/lease_step.rs|        Step::Free => s.rp == Rp::Wait(n as nat),|        Step::Free => s.rp matches Rp::Wait(_),|root freed before every flagged CPU settled"
  "crates/kernel/verus/lease_step.rs|crates/kernel/src/lease_step.rs|settled_spec(s.cpus[k as int].held, s.r)),|true),|reclaimer stops waiting before the lessee leaves the root"
  "crates/kernel/verus/lease_step.rs|crates/kernel/src/lease_step.rs|s.cpus[c].pc == Pc::Idle \&\& !s.rl \&\& root != 0|s.cpus[c].pc == Pc::Idle \&\& root != 0|lease published without SCHED races past the reclaimer's request scan"
  "crates/kernel/verus/lease_step.rs|crates/kernel/src/lease_step.rs|        Step::Left(c) => 0 <= c < n \&\& s.cpus[c].pc == Pc::Off,|        Step::Left(c) => 0 <= c < n \&\& s.cpus[c].pc == Pc::Leaving,|lessee clears held before switching CR3 off the leased root"
  "crates/kernel/verus/lease_step.rs|crates/kernel/src/lease_step.rs|                let hit = request_spec(x.held, x.held_pid, s.r, s.p);|                let hit = request_spec(x.held, x.held_pid, s.r, s.p) \&\& k > 0;|request skips a CPU that holds the root"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            if parent == root {|            if parent == root \&\& k > 0 {|gate misses a direct child running on the first CPU"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|    if !other_running {|    if true {|gate says quiescent while a non-root task runs"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            if pp == parent \&\& !contains(\&tree, pid) {|            if pp == parent \&\& pp == root \&\& !contains(\&tree, pid) {|tree walk stops at depth one (grandchild running not seen)"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            if running[k].1 == parent \&\& running[k].0 != root {|            if running[k].1 == parent \&\& running[k].0 != root \&\& i == 0 {|tree walk checks only children of root"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|        FzStep::Dispatch(j) => if !s.lock \&\& 0 <= j < s.parked.len() {|        FzStep::Dispatch(j) => if 0 <= j < s.parked.len() {|other CPU dispatches a member while the freezer holds the lock"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|        FzStep::Capture => if s.lock \&\& !spec_tree_running(s.parked, s.running, root) {|        FzStep::Capture => if s.lock {|capture without the running-in-tree gate (torn image)"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            Some(FzSt { mem: s.saved->Some_0, cap: None, ..s })|            Some(FzSt { mem: s.saved->Some_0.insert(root, 0), cap: None, ..s })|thaw does not reproduce the saved image"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            else if !shared(s, k, s.live[k]) {|            else if !shared(s, k, s.live[k]) \|\| s.img is Some {|CoW write lands in place on a frame the image shares"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|    \|\|\| s.img is Some \&\& exists|    \|\|\| false \&\& exists|cowref ignores the snapshot image's mappings"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|                data: if shared(s, k, s.live[k]) { s.data } else { s.data.remove(s.live[k]) }, ..s })|                data: s.data.remove(s.live[k]), ..s })|unmap frees a frame the image still maps"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|{ r[t - base] } else { s.regs[t] })|{ s.regs[t] } else { s.regs[t] })|thaw resumes from live registers, not the captured frames"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|        out.push(members[i]);|        out.push((members[i].0, i));|thaw_frames drops the captured parent slot"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|    out.push((root, usize::MAX));|    out.push((root, 0));|thaw_frames gives the root a parent slot"
  "crates/kernel/verus/freeze_gate.rs|crates/kernel/src/freeze_gate.rs|            return Some(j);|            return Some(index.len() - 1);|parent_slot returns a later slot than the first match"
  "crates/kernel/verus/durable_publish.rs|crates/kernel/src/durable_publish.rs|Step::FsyncObj, Step::LinkObj,|Step::LinkObj, Step::FsyncObj,|durable publish links the object before its data fsync (torn object on crash)"
  "crates/kernel/verus/durable_publish.rs|crates/kernel/src/durable_publish.rs|Step::SyncObjDir, Step::StageHead, Step::FsyncHead, Step::ReplaceHead, Step::SyncHeadDir]|Step::StageHead, Step::FsyncHead, Step::ReplaceHead, Step::SyncObjDir, Step::SyncHeadDir]|durable head renamed before the object directory is synced (head names a missing object)"
  "crates/kernel/verus/durable_publish.rs|crates/kernel/src/durable_publish.rs|Step::FsyncHead, Step::ReplaceHead, Step::SyncHeadDir]|Step::ReplaceHead, Step::FsyncHead, Step::SyncHeadDir]|durable head renamed before its data fsync (torn head)"
  "crates/kernel/verus/durable_publish.rs|crates/kernel/src/durable_publish.rs|Step::ReplaceHead, Step::SyncHeadDir]|Step::UnlinkHead, Step::LinkHead, Step::SyncHeadDir]|durable head replaced by unlink-then-link (crash loses the acknowledged head)"
  "crates/kernel/verus/durable_publish.rs|crates/kernel/src/durable_publish.rs|Step::ReplaceHead, Step::SyncHeadDir]|Step::ReplaceHead, Step::FsyncHead]|durable publish acknowledged before the head directory sync (ack lost on crash)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|        (charge_step(acc, since, now), true)|        (acc, true)|exit drops the exiting task's final interval (retire_step lost time)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|if here { (charge_spec(acc, since, now), true) }|if here { (acc, true) }|ledger model: exit charges nothing (time lost across exit)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|(charge_spec(acc, since, now), true) } else|(charge_spec(acc, since, now), false) } else|exit leaves the CPU running the exited task (its bill keeps growing after reap)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|KEv::Dispatch(_, k) => k < n && !dead.contains(k),|KEv::Dispatch(_, k) => k < n,|an exited task key re-dispatched (pid reuse) adds to a final bill"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    let d = if now > since { now - since } else { 0 };|    let d = if now > since { now - since } else { since - now };|a clock read behind the dispatch stamp bills CPU time (thaw/TSC skew overcharge)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|        acc + d|        acc + d / 2|busy CPU time under-billed (conservation broken)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    let s = if sys < ps {|    let s = if false {|cpu.stat system_usec goes backward across reads"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    } else if sys > hi {|    } else if sys > total {|cpu.stat user_usec goes backward across reads"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    let total = if usage > floor { usage } else { floor };|    let total = usage;|cpu.stat usage_usec goes backward when the usage source drops"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    \|j: u64\| if j == k { b(j) + d } else { b(j) }|    \|j: u64\| if j == k { b(j) + d + d } else { b(j) }|per-tenant billing double counts a running delta"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|Some((s, k)) => bump(b, k, delta_spec(s, t)), None => b };|Some((s, k)) => bump(b, k, delta_spec(s, t)), None => bump(b, 0, delta_spec(last, t)) };|idle CPU time billed to a tenant"
  "crates/kernel/verus/cgroup_members.rs|crates/kernel/src/cgroup_members.rs|ns == r.ns && (|(|cgroup.procs/threads lists tasks from another pid namespace (tenant leak)"
  "crates/kernel/verus/cgroup_members.rs|crates/kernel/src/cgroup_members.rs|(me == r.pid |(true |cgroup.procs lists zombies of other processes"
  "crates/kernel/verus/cgroup_members.rs|crates/kernel/src/cgroup_members.rs|            if r.tid == r.pid {|            if true {|cgroup.procs lists non-leader thread ids"
  "crates/kernel/verus/cgroup_members.rs|crates/kernel/src/cgroup_members.rs|            threads.push(r.tid);|            threads.push(r.vpid);|cgroup.threads lists process ids instead of thread ids"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    if end \& OFF != 0 {|    if false {|KPTI TSS slot of a stack not ending on a page boundary"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    let b = match tss_slot(base + bytes, bytes, slot) {|    let b = match tss_slot(base, bytes, slot) {|AP RSP0 stack overlaps the #DF IST stack"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    let lim = 0xffff_ffff_ffff_f000u64;|    let lim = 0xffff_ffff_ffff_ffffu64;|KPTI section span whose page-rounded end wraps accepted"
  "crates/hal/verus/ring3_root.rs|crates/hal/src/ring3_root.rs|active != entry && !gated|active != entry && gated|plain return resumes Ring 3 on a root a handler switched to (ungated)"
  "crates/hal/verus/ring3_root.rs|crates/hal/src/ring3_root.rs|active != entry && !gated|!gated|gated return root forced to the entry root over the gate decision"
  "crates/kernel/verus/pid_space.rs|crates/kernel/src/pid_space.rs|        self.next = PID_BASE;|        self.next = self.next;|new session inherits the previous tenant's pid counter (fork-rate channel)"
  "crates/kernel/verus/pid_space.rs|crates/kernel/src/pid_space.rs|        if self.next > PID_LAST {|        if false {|pid space wraps past pid_max instead of failing"
  "crates/kernel/verus/pid_space.rs|crates/kernel/src/pid_space.rs|        self.next = p + 1;|        self.next = p + 2;|allocation sequence skips ids (view not PID_BASE + k)"
  "crates/kernel/verus/pid_space.rs|crates/kernel/src/pid_space.rs|self.next > PID_LAST - (n as i64) + 1|self.next >= PID_LAST - (n as i64) + 1|thaw reservation rejects exact remaining capacity"
  "crates/kernel/verus/tenant_roots.rs|crates/kernel/src/tenant_roots.rs|\|\| root.len() <= 1 {|\|\| root.len() < 1 {|C2: tenant root / admitted (every path is under it)"
  "crates/kernel/verus/tenant_roots.rs|crates/kernel/src/tenant_roots.rs|let busy = self.tenants[i] == tenant|let busy = false|C2: a tenant may mount a second root"
  "crates/kernel/verus/tenant_roots.rs|crates/kernel/src/tenant_roots.rs|\|\| is_under_bytes(\&root, \&self.roots[i])|\|\| false|C2: a root nested under another tenant's root admitted"
  "crates/kernel/verus/tenant_roots.rs|crates/kernel/src/tenant_roots.rs|\|\| is_under_bytes(\&self.roots[i], \&root);|\|\| false;|C2: a root covering another tenant's root admitted"
  "crates/kernel/verus/tenant_roots.rs|crates/kernel/src/tenant_roots.rs|                self.roots.remove(i);|                self.roots.remove(0);|teardown unmounts another tenant's root (registry pairs desync)"
  "crates/kernel/verus/snap_scope.rs|crates/kernel/src/snap_scope.rs|    owner == caller && epoch == cur_epoch|    epoch == cur_epoch|snapshot resolves for any pid of the session (owner check dropped)"
  "crates/kernel/verus/snap_scope.rs|crates/kernel/src/snap_scope.rs|    owner == caller && epoch == cur_epoch|    owner == caller|snapshot resolves in a later session (reused pid thaws it)"
  "crates/kernel/verus/snap_scope.rs|crates/kernel/src/snap_scope.rs|        self.epoch = self.epoch + 1;|        self.epoch = self.epoch;|session end does not retire the epoch"
  "crates/kernel/verus/snap_scope.rs|crates/kernel/src/snap_scope.rs|if self.next_id == u64::MAX \|\| self.epoch == u64::MAX {|if self.next_id >= u64::MAX - 1 \|\| self.epoch == u64::MAX {|snapshot rejects the last usable id"
  "crates/kernel/verus/snap_scope.rs|crates/kernel/src/snap_scope.rs|        self.next_id = 1;|        self.next_id = self.next_id;|snapshot ids carry across sessions (freeze-count channel)"
  "crates/hal/verus/percpu_id.rs|crates/hal/src/percpu_id.rs|    if a < MAX_CPUS { a } else { MAX_CPUS - 1 }|    if a < MAX_CPUS { a } else { MAX_CPUS }|cpu_id indexes per-CPU arrays out of bounds on a clobbered TSC_AUX"
  "crates/hal/verus/percpu_id.rs|crates/hal/src/percpu_id.rs|    (index as u32, 0)|    ((index as u32) >> 1, 0)|two CPUs programmed with the same identity"
  "crates/hal/verus/syscall_msr.rs|crates/hal/src/syscall_msr.rs|let s = star == STAR_SPEC;|let s = star & 0xffff_ffff_ffff == STAR_SPEC;|SYSRET base without RPL 3 accepted (AMD user SS=0x18 #GP)"
  "crates/hal/verus/syscall_msr.rs|crates/hal/src/syscall_msr.rs|let f = fmask & FMASK_REQUIRED == FMASK_REQUIRED;|let f = fmask & 0x4700 == 0x4700;|FMASK that leaves AC set on SYSCALL entry accepted (SMAP bypass)"
  "crates/hal/verus/syscall_msr.rs|crates/hal/src/syscall_msr.rs|f && lo <= lstar && lstar < hi|f && lo <= lstar && lstar <= hi|LSTAR one past .kentry accepted (entry unmapped under the user CR3)"
  "crates/hal/verus/idle_timer.rs|crates/hal/src/idle_timer.rs|        None => IdleTimer::Off,|        None => IdleTimer::Keep,|idle CPU with no timers keeps a periodic tick (K-d)"
  "crates/hal/verus/idle_timer.rs|crates/hal/src/idle_timer.rs|            let frac = lo * cpm / 1_000_000;|            let frac = (lo * cpm + 999_999) / 1_000_000;|idle one-shot rounds up and fires after the deadline"
  "crates/hal/verus/idle_timer.rs|crates/hal/src/idle_timer.rs|                IdleTimer::OneShot(1)|                IdleTimer::OneShot(0)|zero one-shot count never fires (sleeper hangs)"
  "crates/kernel/verus/vfs_index_step.rs|crates/kernel/src/vfs_index_step.rs|    if level < LEVELS - 1 {|    if level < LEVELS {|merged-index descent goes past the last trie level (unbounded lookup cost)"
  "crates/kernel/verus/vfs_index_step.rs|crates/kernel/src/vfs_index_step.rs|    ((hash >> (level * BITS) as u64) \& 31) as u32|    ((hash >> (level * BITS) as u64) \& 63) as u32|merged-index child slot outside the 32-way branch"
  "crates/kernel/verus/vfs_index_step.rs|crates/kernel/src/vfs_index_step.rs|                steps += 1;|                steps += 2;|ghost lookup step count drifts from trie depth"
  "crates/kernel/verus/vfs_index_merge.rs|crates/kernel/src/vfs_index_merge.rs|        true => IndexEdit::Remove,|        true => IndexEdit::Insert,|freeze indexes a whiteout as a file (deleted path resurrected)"
  "crates/kernel/verus/vfs_index_merge.rs|crates/kernel/src/vfs_index_merge.rs|    } else if is_whiteout {|    } else if false {|walk ignores whiteouts (decision drifts from its spec)"
  "crates/kernel/verus/vfs_index_merge.rs|crates/kernel/src/vfs_index_merge.rs|            WalkStep::Hidden => None,|            WalkStep::Hidden => walk(layers.drop_last(), k),|index disagrees with a walk that sees through whiteouts"
  "crates/kernel/verus/vfs_index_merge.rs|crates/kernel/src/vfs_index_merge.rs|                IndexEdit::Insert => top[k],|                IndexEdit::Insert => index_of(layers.drop_last(), k),|index keeps the older layer's entry over the newer one"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|        if kids[i - 1].0 == s {|        if kids[i - 1].0 != s {|HAMT lookup descends into the wrong child slot"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|                        out[i] = (ka, v);|                        out.push((ka, v));|HAMT replace appends a duplicate key to a collision bucket"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|        kids.push((ib, b));|        kids.push((ia, b));|HAMT split files the new leaf under the old leaf's slot"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|            if out.len() == 1 \&\& is_leaf_node(\&*out[0].1) {|            if out.len() == 1 {|HAMT remove hoists a branch above its level"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|    ((h >> (level * 5) as u64) \& 31) as u32|    ((h >> (level * 5) as u64) \& 15) as u32|HAMT slot drops a hash bit"
  "crates/kernel/verus/vfs_index.rs|crates/kernel/src/vfs_index.rs|                    self.root = root;|                    self.root = None;|HAMT remove drops the whole index"
  "crates/hal/verus/pagebuf_view.rs|crates/hal/src/pagebuf_view.rs|frame % PAGE != 0 {|frame % PAGE == 7 {|PageBuf view of a misaligned token straddles two frames"
  "crates/hal/verus/pagebuf_view.rs|crates/hal/src/pagebuf_view.rs|        Some(v) if v <= u64::MAX - PAGE => Some(v),|        Some(v) => Some(v),|PageBuf view wraps the address space"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    if top - p > 4096 - slot {|    if false {|KPTI maps an entry stack page that misses the frame or slot block"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    let p = low \& !OFF;|    let p = top \& !OFF;|KPTI entry stack page misses the interrupt frame below top"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|let retry = replace_delta(remaining, old, new, limit);|let retry = replace_delta(used, old, new, limit);|retry ignores orphan refund"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|let closed = replace_delta(used, displaced, copied, limit);|let closed = replace_delta(used, displaced, copied + 1, limit);|last close retains an orphan slot"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|used - old > limit - new|used - old >= limit - new|replacement rejects an exact fit"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|Some((used - old) + new)|Some(new)|replacement drops charges belonging to other names"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|DeltaOp::SetLimit(x) => (u, x, if u >= x { u as int } else { x as int }),|DeltaOp::SetLimit(x) => (u, x, x as int),|race: delta quota lowered below usage claimed to bound usage"
  "crates/kernel/verus/link_charge.rs|crates/kernel/src/link_charge.rs|    if old <= used \&\& used as int - old as int + new as int <= limit as int {|    if old <= used {|disk-delta replacement model ignores the quota"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|used > max - n {|used > max {|charge accepts used + n beyond max (quota bypass)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|    if n > used {|    if n > used + 1 {|refund drives usage below zero"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|        Some(v) => Some((v, charged + n)),|        Some(v) => Some((v, charged)),|Txn rollback leaks the charge (tally misses n)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|let start = used - charged;|let start = used - charged / 2;|Txn rollback refunds only part of the transaction"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|uncharge_step(used, 1)|uncharge_step(used, 2)|reap releases two tasks (pids undercount)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|pids_spawn_step(used: u64, n: u64, max: u64) -> Option<u64> {|pids_spawn_step(used: u64, n: u64, max: u64) -> Option<u64> { let n = 0u64;|spawn charges nothing (pids.max bypass)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|uncharge_step(used, n)|uncharge_step(used, n / 2)|thread exit releases only half (pids leak)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|if was { (charged, 0) } else { (charged + 1, 1) }|if was { (charged, 1) } else { (charged + 1, 1) }|fd install over an open slot double-charges the ledger"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|if was { (charged, 0) } else { (charged + 1, 1) }|if was { (charged, 0) } else { (charged + 1, 0) }|fd install into an empty slot is never charged (ENFILE bypass)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|(charged - 1, 1)|(charged - 1, 0)|fd close never refunds the ledger"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|if survives { n + 1 } else { n }|if survives { n + 1 } else { n + 1 }|fork charges slots that are not copied (fd overcharge)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|if survives { n + 1 } else { n }|if survives { n } else { n }|fork copy is never charged (ENFILE bypass)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|let drop = exec && cloexec;|let drop = cloexec;|fork drops CLOEXEC slots (charge != child occupancy)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|let drop = exec && cloexec;|let drop = exec;|exec closes every fd, not just CLOEXEC"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|let clo = if i < cloexec.len() { cloexec[i] } else { false };|let clo = if i < cloexec.len() { cloexec[i] } else { true };|fd beyond the cloexec array closed on exec"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|n = fd_count_step(n, survives);|        n = fd_count_step(n, slots[i].is_some());|fork charges CLOEXEC slots exec drops"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|                if u >= x { u } else { x }|                x|race: a limit lowered below usage claimed to bound usage (cap ignores usage at the lowering)"
  "crates/kernel/verus/quota_step.rs|crates/kernel/src/quota_step.rs|        lemma_race_bound(used, max, ops.drop_last());|        let _ = 0u8;|race bound for arbitrary interleavings asserted without induction"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|path[prefix.len()] == b'/'|path[prefix.len()] != 0|is_under accepts a sibling sharing a name prefix (/a vs /ab)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|if p[j] == b'.'|if p[j] == b'!'|normalized check lets . and .. components through to the backing walk"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|            return path.len();|            return 0;|strip of / from / keeps the slash instead of empty"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|    prefix.len()|    prefix.len() - 1|strip keeps the last target byte (backing path escapes the mount source)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        return Join::Rest;|        return Join::Concat;|join under / doubles the leading slash"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        return Join::Base;|        return Join::Rest;|join with empty rest drops the mount source"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        if is_normalized_bytes(bytes_of(\&s)) {|        if bytes_of(\&s).len() > 0 {|NormPath::new admits an unnormalized mount target/source"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        if r.len() == 0 { seq![0x2fu8] } else { r }|        r|pivot_root remaps the new root to an empty target"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        proof! { use_type_invariant(self); }|        proof! { }|NormPath bytes not tied to the type invariant"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        join_spec(pr, rest_spec(p, seq![0x2fu8]))|        join_spec(pr0, rest_spec(p, seq![0x2fu8]))|pivot_root hangs the old root under an empty put_old"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        \|\| !is_under_bytes(path, target)|        \|\| false|resolve_plan joins a path not under the selected mount target (covering trusted)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        \|\| !is_normalized_bytes(source)|        \|\| false|resolve_plan trusts an unnormalized renamed-directory source"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|    let k = if off == path.len() {|    let k = if off + 1 >= path.len() {|resolve_plan drops a one-byte rest (backing path loses its last component)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|    } else if source.len() == 1 \&\& source[0] == b'/' {|    } else if source.len() == 2 {|resolve_plan concatenates under / (double leading slash)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|contained(root), under_spec(s, root), under_spec(p, t),|contained(root), under_spec(p, t),|walk theorem drops the mount-source-under-tenant-root premise"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        lemma_step_contained(tr[i - 1], cfg, qs[i - 1], tr[i]);|        |walk induction step skipped (no per-step containment)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|is_under_bytes(path, t) \&\& t.len() >= best_len|is_under_bytes(path, t) \&\& t.len() > best_len|covering picks the first-mounted of equally long targets (shadowed mount wins)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|if is_under_bytes(path, t) \&\& t.len()|if t.len() > 0 \&\& t.len()|covering picks a mount whose target does not cover the path"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|            found = true;|            found = i == 0;|covering loses track of a later covering mount (not maximal)"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|    if !tmpfs \&\& is_under_bytes(|    if false \&\& is_under_bytes(|bind/proc mount reaches the private tmpfs store"
  "crates/kernel/verus/mount_path.rs|crates/kernel/src/mount_path.rs|        Join::Concat => string_concat(string_from(source), rest),|        Join::Concat => string_from(rest),|String join drops the mount source (backing escapes source)"
  "crates/kernel/verus/rng_core.rs|crates/kernel/src/rng_core.rs|    s[2] ^= s[0];|    s[2] ^= s[1];|CSPRNG step diverges from the proved injective xoshiro step"
  "crates/kernel/verus/rng_core.rs|crates/kernel/src/rng_core.rs|    s[1] ^= e[1].wrapping_add(epoch);|    s[1] ^= e[0].wrapping_add(epoch);|fork reseed ignores one entropy word"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|ack: s.ack.insert(s.inst[i].cpu, s.inst[i].v),|ack: s.ack.insert(s.inst[i].cpu, s.gen),|responder acks a generation newer than the one its flush covered"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|        fresh: s.fresh.insert(s.inst[i].cpu, s.gen),|        fresh: s.fresh.insert(s.inst[i].cpu, s.gen - 1),|flush races a publish (flush not ordered after the generation read)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|        if blocks(c, me, t, v, g) {|        if c + 1 < a.cpus() \&\& blocks(c, me, t, v, g) {|scan_acked skips the last CPU (frame freed before its ack)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|    a.publish(g);|    a.publish(g - 1);|shootdown publishes a stale generation (old acks free the frame)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|        any = any \|\| (c != me \&\& t);|        any = any \|\| (c == me \&\& t);|shootdown treats remote targets as local-only (frees without any ack)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|    c != me \&\& target \&\& acked < g|    c != me \&\& target \&\& acked + 1 < g|all_acked accepts a target one generation behind"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|        if c != me \&\& a.is_target(c) {|        if c + 1 < a.cpus() \&\& c != me \&\& a.is_target(c) {|shootdown skips the IPI to the last target (certified round misses a CPU)"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|    let ok = shootdown(generation, a, va, spins);|    let ok = shootdown(generation, a, va, spins) \|\| retries > 0;|retry glue reports success after every round timed out"
  "crates/hal/verus/tlb_ack.rs|crates/hal/src/tlb_ack.rs|        if shootdown(generation, a, va, spins) {|        if shootdown(generation, a, va, spins) \|\| round > 0 {|retry glue certifies a round on an earlier round's acks"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|        return USER_MIN <= user_ptr \&\& user_ptr < USER_MAX;|        return USER_MIN <= user_ptr \&\& user_ptr <= USER_MAX;|empty user range accepts USER_MAX (kernel-adjacent address)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|cs \& 3 != 0|cs \& 1 != 0|usercopy fixup recovers a fault taken in user mode (CPL 2)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|        if page == last {|        if page >= first {|span validation accepts after checking only the first page"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|if entry \& user_bit != user_bit {|if entry \& user_bit == user_bit {|map leaves a user leaf under a supervisor-only upper table (U not promoted)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|flags.is_wx_violation()|false|map admits a writable+executable leaf (W^X)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|    m.write(table, p1_index(vaddr), 0);|    m.write(table, p2_index(vaddr), 0);|unmap clears a cell off the walked leaf"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|    } else if word / HOLDERS == tenant \&\& n < HOLDERS - 1 {|    } else if n < HOLDERS - 1 {|core claim admits a second tenant onto an owned core"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|        release: claim \&\& held != NO_TENANT,|        release: false,|gate keeps the previous tenant claim when switching"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|if !kept && v != 0 {|if v != 0 {|prune clears a kept (possibly cached) root"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|    plan[free] = Some(r);|    plan[0] = Some(r);|prune overwrites a slot that may hold a kept root"
  "crates/hal/verus/rootset.rs|crates/hal/src/rootset_plan.rs|        if v == 0 \&\& free == SLOTS {|        if free == SLOTS {|place picks a non-free slot"
  "crates/hal/verus/frame_spec.rs|crates/hal/src/frame_spec.rs|    if quiescent(s, f) {|    if cnt(s.pins, f) == 0 {|frame freed while a PTE or unacked TLB entry still reaches it"
  "crates/hal/verus/frame_spec.rs|crates/hal/src/frame_spec.rs|!s.refs.dom().contains(f), cnt(s.ptes, f) == 0,|!s.refs.dom().contains(f),|a live private frame still mapped by a PTE is promoted to shared"
  "crates/hal/verus/frame_lock_model.rs|crates/hal/src/frame_lock_model.rs|St { free: s.free.remove(f), pc:|St { free: s.free, pc:|concurrent alloc leaves the frame free (two holders)"
  "crates/hal/verus/frame_lock_model.rs|crates/hal/src/frame_lock_model.rs|pc: s.pc.insert(t, Pc::Idle) },|pc: s.pc },|freer keeps the frame after free (use after free)"
  "crates/hal/verus/frame_lock_model.rs|crates/hal/src/frame_lock_model.rs|Step::Use(t) => !(s.pc[t] is Got),|Step::Use(_t) => true,|allocator model permits use before the new holder scrubs"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|            Pc::Retiring(_, g) => scanned(s, g),|            Pc::Retiring(_, g) => true,|frame freed before every CPU acknowledged its shootdown"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|            Pc::Scrubbed(_, mapped) => !mapped,|            Pc::Scrubbed(_, mapped) => true,|user-mapped frame freed without a shootdown"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|Pc::Retiring(held(s.pc[t]), (s.gen + 1) as nat)),|Pc::Retiring(held(s.pc[t]), s.gen)),|shootdown reuses the last generation (stale ack satisfies it)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|            cached: s.cached.filter(\|p: (nat, u64)\| p.0 != c),|            cached: s.cached,|responder acknowledges without flushing its TLB"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|        Step::Respond(c, v) => c < s.ack.len() \&\& v <= s.gen,|        Step::Respond(c, v) => c < s.ack.len(),|responder acknowledges a generation not yet published"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|        Step::Alloc(t, f) => St { free: s.free.remove(f),|        Step::Alloc(t, f) => St { free: s.free,|concurrent alloc leaves the frame free (two holders across CPUs)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    !was_present \|\| acked|    !was_present \|\| true|refinement: production may_release frees a retiring frame before the shootdown scan"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    if !acked \|\| entry|    if false \|\| entry|refinement: production reclaim_leaf hands back an unacknowledged frame"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    if !acked \|\| entry \& (FLAG_PRESENT \| FLAG_PROT_NONE) == 0 {|    if !acked \|\| entry \& FLAG_PRESENT != 0 {|refinement: reclaim_leaf treats a present leaf as never cached"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|    \&\&\& (p is Retiring \&\& acked ==> scanned(s, p->Retiring_1))|    \&\&\& true|refinement abstraction drops the shootdown postcondition (gate proof vacuous)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|    \&\&\& p != Pc::Scrubbed(held(p), true)|    \&\&\& true|refinement: gate before the PTE is cleared (still-mapped frame freed)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|    \&\&\& forall\|a: u64\| src(a) ==> !#[trigger] rest(a)|    \&\&\& true|alloc refinement: sources overlap (a frame on the stack and in the bitmap is issued twice)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|crate::frame_bump::carve(start, len, 4096)|crate::frame_bump::carve(start, len, 0)|alloc refinement: bump issue does not advance past the frame (double alloc)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|    crate::frame_scrub::scrub_span(sc, head, 1);|    crate::frame_scrub::scrub_span(sc, head, 0);|alloc refinement: issued frame exposed without being zeroed"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_bitmap.rs|    base + (w as u64 * 64 + b) * 4096|    base + (w as u64 * 32 + b) * 4096|production frame_addr aliases two bitmap bits (double alloc)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_stack.rs|    let a = stack[n];|    let a = stack[0];|production stack pop issues a frame it keeps on the stack"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    Ok((e, reclaim_leaf(e, acked)))|    let acked = { let _ = l.clear(); acked }; Ok((e, reclaim_leaf(e, acked)))|premise: unmap clears the PTE after its shootdown (ack of an older generation)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    Ok((e, reclaim_leaf(e, acked)))|    Ok((e, reclaim_leaf(e, true)))|premise: unmap reclaims with no shootdown of the cleared leaf"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    let acked = !present \|\| l.shootdown();|    let acked = !present \|\| l.shootdown(); let acked = { let _ = l.clear(); acked };|premise: replace path rewrites the PTE after its shootdown"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    let acked = !present \|\| l.shootdown();|    let acked = true;|premise: replaced present leaf released without a shootdown"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|            final(self).published() > old(self).published(),|            final(self).published() >= old(self).published(),|premise: shootdown may reuse the generation current at the clear (stale ack)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/tlb_retire.rs|    \&\&\& l.cleared_at()->Some_0 < l.published()|    \&\&\& l.cleared_at()->Some_0 <= l.published()|premise: ack of the clear-time generation accepted (model Retiring gen not covered)"
  "crates/hal/verus/frame_tlb_model.rs|crates/hal/src/frame_tlb_model.rs|        Step::Alloc(t, f) => s.pc.dom().contains(t) \&\& s.pc[t] == Pc::Idle \&\& s.free.contains(f),|        Step::Alloc(t, f) => s.pc.dom().contains(t) \&\& s.pc[t] == Pc::Idle,|model Alloc issues a frame that is not free"
  "crates/hal/verus/iommu_spec.rs|crates/hal/src/iommu_spec.rs|ledger: s.ledger.remove(f), pt: s.pt.remove((d, f))|ledger: s.ledger.remove(f), pt: s.pt|IOMMU unmap revokes the grant but leaves the PTE"
  "crates/hal/verus/kpti_spec.rs|crates/hal/src/kpti_spec.rs|    va % PAGE == 0 \&\& in_span(va, s)|    va % PAGE == 0|KPTI template maps pages outside the allowlist spans"
  "crates/kernel/verus/pathwalk.rs|crates/kernel/src/pathwalk.rs|        if clen == 2 \&\& dot \&\& scratch[start + 1] == b'.' {|        if clen == 2 \&\& dot \&\& scratch[start + 1] == b'x' {|walk appends a '..' component (escapes the tenant root)"
  "crates/kernel/verus/pathwalk.rs|crates/kernel/src/pathwalk.rs|        if clen == 1 \&\& dot {|        if clen == 1 \&\& dot \&\& false {|walk appends a '.' component"
  "crates/kernel/verus/pathwalk.rs|crates/kernel/src/pathwalk.rs|    if k - 1 < n { k - 1 } else { 0 }|    if k - 1 < n { k } else { 0 }|'..' leaves a trailing slash / empty component"
  "crates/hal/verus/frame_bitmap.rs|crates/hal/src/frame_bitmap.rs|(bm[word] >> bit) \& 1 == 1 {|(bm[word] >> bit) \& 1 == 2 {|bitmap release accepts a double free"
  "crates/hal/verus/frame_bitmap.rs|crates/hal/src/frame_bitmap.rs|    let n = w \& !(1u64 << bit);|    let n = w \& (w >> 1);|bitmap take_free clears the wrong bits"
  "crates/hal/verus/shared_refs.rs|crates/hal/src/shared_refs.rs|Ok(RefStep::Keep(count - 1))|Ok(RefStep::Keep(count))|shared refcount Dec loses no reference"
  "crates/hal/verus/shared_refs.rs|crates/hal/src/shared_refs.rs|                hole < h \&\& h <= j|                hole <= h \&\& h <= j|RefTable delete moves an entry whose home is the hole (key unreachable)"
  "crates/hal/verus/shared_refs.rs|crates/hal/src/shared_refs.rs| self.len >= N - N / 4 {| self.len > N - N / 4 {|RefTable register exceeds its load bound (probe may never find an empty slot)"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|self.seq - since >= WAKE_RING as u64|self.seq - since > WAKE_RING as u64|woken_since trusts a ring that wrapped onto its oldest slot (lost wakeup)"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|if key.is_none() {|if false {|wake-all not remembered by the wake ring (lost wakeup)"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|        self.all = now;|        self.all = 0;|RunQueue::reset keeps answering from stale ring slots"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|let q = since + d + 1;|let q = since + d;|woken_since reads the slot of an event at or before the snapshot (stale or pre-reset key answers true)"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|if hit(k) {|if !hit(k) {|woken_since misses a wake of a waited key"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|require !hits(pre.log, since as int, \\|x: int\\| keys.contains(x));|require true;|switch_out blocks without consulting woken_since (C11 lost wakeup)"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|update task = after_wake(pre.task, Some(k));|update task = pre.task;|drain_pipe_wakes drops a queued key without waking its waiters"
  "crates/kernel/verus/wake_ring.rs|crates/kernel/src/wake_ring.rs|update pending = pre.pending.insert(c, pend_of(pre.pending, c).insert(k));|update pending = pre.pending;|pipe mutation not queued on the per-CPU pending list (keyed wake lost)"
  "crates/kernel/verus/pipe_wake_decide.rs|crates/kernel/src/linux_abi/pipe_wake/decide.rs|        if q[i] == key {|        if q[i] == key \|\| i == 0 {|pipe_wake::note drops a key when the pending list is non-empty (lost keyed wake)"
  "crates/kernel/verus/pipe_wake_decide.rs|crates/kernel/src/linux_abi/pipe_wake/decide.rs|    q.push(key);|    q.push(key); q.remove(0);|pipe_wake::note evicts an older pending key (lost keyed wake)"
  "crates/kernel/verus/pipe_wake_decide.rs|crates/kernel/src/linux_abi/pipe_wake/decide.rs|        keys.push(IO_KEY);|        keys.pop();|drain_pipe_wakes drops a queued key instead of adding the IO wake"
  "crates/kernel/verus/pipe_wake_decide.rs|crates/kernel/src/linux_abi/pipe_wake/decide.rs|    if !keys.is_empty() {|    if false {|drain_pipe_wakes never wakes blocking read/write on IO"
  "crates/kernel/verus/pipe_wake_decide.rs|crates/kernel/src/linux_abi/pipe_wake/decide.rs|        keys.contains(k) \|\| (keys.len() > 0 \&\& k == IO_KEY),|        keys.contains(k) \|\| k == IO_KEY,|lemma claims an IO wake from an empty drain (spec not vacuous)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    matches!(entry, Some(true))|    false|futex end_wait drops a counted wake on signal (EINTR instead of 0)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    !matches!(entry, Some(false))|    matches!(entry, Some(true))|futex re-check returns EAGAIN for a parked waiter already unparked"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    w_key == key \&\& !w_woken \&\& w_pid != waker|    w_key == key \&\& w_pid != waker|futex wake re-counts an already woken waiter"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|                reported: s.reported + if s.q[i].woken { 1nat } else { 0nat },|                reported: s.reported,|model: counted wake of a cancelled waiter vanishes (lost wakeup)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|        wake_from(q, i + 1, n, key, max, waker, up)|        wake_from(q, i + 2, n, key, max, waker, up)|model: wake skips the entry after an ineligible one (FIFO broken)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|        let r = wake_from(q.remove(i), i, n + d, key, max, waker, up);|        let r = wake_from(q.remove(i), i, n + 1, key, max, waker, up);|model: stale parked entry counted against max (wake withheld)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    matches!(entry, Some(true))|    false|futex end_wait drops a counted wake on signal (EINTR instead of 0)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    !matches!(entry, Some(false))|    matches!(entry, Some(true))|futex re-check returns EAGAIN for a parked waiter already unparked"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|    w_key == key \&\& !w_woken \&\& w_pid != waker|    w_key == key \&\& w_pid != waker|futex wake re-counts an already woken waiter"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|                reported: s.reported + if s.q[i].woken { 1nat } else { 0nat },|                reported: s.reported,|model: counted wake of a cancelled waiter vanishes (lost wakeup)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|        wake_from(q, i + 1, n, key, max, waker, up)|        wake_from(q, i + 2, n, key, max, waker, up)|model: wake skips the entry after an ineligible one (FIFO broken)"
  "crates/kernel/verus/futex_decide.rs|crates/kernel/src/linux_abi/futex_decide.rs|        let r = wake_from(q.remove(i), i, n + d, key, max, waker, up);|        let r = wake_from(q.remove(i), i, n + 1, key, max, waker, up);|model: stale parked entry counted against max (wake withheld)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|            update pending = pre.pending + 1;|            update pending = pre.pending;|post_signal for a new pid does not bump PENDING (zero hint hides queued signal)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|            update pending = 1 + pre.pending;|            update pending = pre.pending;|post_unpark does not bump PENDING (zero hint hides queued unpark)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|update sig = pre.sig.remove(pid);|update sig = pre.sig;|take leaves the signal entry queued (signal delivered twice)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|pre.sig.insert(pid, pre.sig[pid].insert(s))|pre.sig.insert(pid, Set::empty().insert(s))|post_signal overwrites earlier queued bits (lost signal)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|update unp = pre.unp.remove(id);|update unp = pre.unp;|take leaves the unpark queued (thread unparked twice)"
  "crates/kernel/verus/sigmail.rs|crates/kernel/src/sigmail.rs|            update pending = 0;|            update pending = pre.pending;|clear keeps a stale PENDING count"
  "crates/kernel/verus/obj_ledger.rs|crates/kernel/src/obj_ledger.rs|quota_step::charge_step(cur, n, max)|quota_step::charge_step(cur, n, u64::MAX)|try_add ignores the limit (overcharge past max)"
  "crates/kernel/verus/obj_ledger.rs|crates/kernel/src/obj_ledger.rs|fetch_sub(n) @|fetch_sub(n / 2) @|sub releases less than charged (leaked quota)"
  "crates/kernel/verus/obj_ledger.rs|crates/kernel/src/obj_ledger.rs|fetch_add(n) @|fetch_add(n / 2) @|add_forced charges less than held (undercount)"
  "crates/kernel/verus/obj_ledger.rs|crates/kernel/src/obj_ledger.rs|                    ok = true;|                    ok = false;|try_add reports failure after a successful CAS (charge leaked)"
  "crates/kernel/verus/obj_ledger.rs|crates/kernel/src/obj_ledger.rs|.charge_limited(n as nat, max as nat,|.charge_limited(n as nat + 1, max as nat,|charge_limited ghost charge off by one from the CAS"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|    if n > m \|\| u > m - n {|    if n > m {|tenant cell charge ignores current usage (usage past max)"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|        Some(pack(u + n, m))|        Some(pack(u, m))|tenant cell charge commits without counting n"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|    if n > u { None } else { Some(pack(u - n, m)) }|    Some(pack(u, m))|tenant cell release accepted without refunding (or past zero)"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|    pack(unpack(w).0, max)|    pack(unpack(w).0.min(max), max)|set_max silently clamps usage (step not the cgroup limit change)"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|    pack(if n > u32::MAX - u { u32::MAX } else { u + n }, m)|    pack(if n > u32::MAX - u { u32::MAX } else { u }, m)|forced charge not counted"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|            update log = pre.log.push(op);|            update log = pre.log;|commit drops the op from the linearization log"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|            CellOp::SetMax(x) => max_nat(x as nat, uw(run_cell(init, p)) as nat),|            CellOp::SetMax(x) => x as nat,|race: lowering max claimed to bound usage already above it"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|            CellOp::Forced(_) => max_nat(cap_cell(init, p), uw(run_cell(init, log)) as nat),|            CellOp::Forced(_) => cap_cell(init, p),|race: forced adoption claimed to stay under the cap"
  "crates/kernel/verus/tenant_cell.rs|crates/kernel/src/tenant_cell.rs|            match atomic_op!(\&self.w => compare_exchange(cur, new) @ AcqRel, Acquire;|            match atomic_op!(\&self.w => compare_exchange(cur, new ^ 1) @ AcqRel, Acquire;|CAS commits a word other than the step of the value it replaced"
  "crates/kernel/verus/snapshot_reader.rs|crates/kernel/src/snapshot_reader.rs|        if self.b.len() < n {|        if self.b.len() < n - 1 {|take reads past the end of the image"
  "crates/kernel/verus/snapshot_reader.rs|crates/kernel/src/snapshot_reader.rs|        if n > self.b.len() as u64 {|        if n > self.b.len() as u64 + 1 {|count exceeds the bytes left (unbounded allocation)"
  "crates/hal/verus/dma_ledger.rs|crates/hal/src/dma_ledger.rs|        if self.did[i] != did {|        if false {|IOMMU revoke strips another domain's DMA grant"
  "crates/hal/verus/dma_ledger.rs|crates/hal/src/dma_ledger.rs|                if self.did[i] == did {|                if true {|IOMMU grant hands a frame owned by another domain (or DID_IOMMU) to a device"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|    (k / 64, 1u64 << (k % 64) as u64)|    (k / 64, 1u64 << (k % 63) as u64)|PCID pending bit marks a different PCID than the one released"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|        let user = if pcide && p != 0 {|        let user = if pcide {|untagged root partner 0x800 loaded NOFLUSH (shared across tenants)"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|        root \| p as u64 \| CR3_NOFLUSH|        root \| p as u64 \| CR3_NOFLUSH \| 1|CR3 value tagged with a PCID other than the assigned one"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|            if pcide && q <= MAX_KPCID {|            if pcide {|partner-range lookup used as a kernel PCID"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|    (p, p \| USER_BIT)|    (p, p)|reuse flush skips the KPTI user partner"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|        pending: \|d: int, q: int\| (s.pending)(d, q) \|\| q == k,|        pending: \|d: int, q: int\| (s.pending)(d, q) \|\| (q == k && d == 0),|release marks the PCID pending on one CPU only"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|    if !pcide \|\| p == 0 {|    if !pcide {|shared PCID 0 loaded NOFLUSH"
  "crates/hal/verus/pcid_reuse.rs|crates/hal/src/pcid_reuse.rs|         (if pcide && p != 0 { shadow|         (if pcide { shadow|model: untagged KPTI partner kept NOFLUSH breaks lemma_no_cross_address_space_hit"
  "crates/kernel/verus/unix_keys.rs|crates/kernel/src/unix_keys.rs|    push_le8(\&mut k, ns);|    push_le8(\&mut k, ns \& 0xff);|abstract key drops namespace bits (cross-tenant name collision)"
  "crates/kernel/verus/unix_keys.rs|crates/kernel/src/unix_keys.rs|    k.push(1u8);|    k.push(2u8);|path key shares the abstract tag"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    let r = (e \& !(W \| COW_SOFT)) \| COW \| w \| generation;|    let r = (e \& !COW_SOFT) \| COW \| w \| generation;|fork CoW mark leaves the parent/child leaf hardware-writable (writes reach the shared frame)"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    let w = if e \& (W \| COW_W) != 0 { COW_W } else { 0 };|    let w = if e \& W != 0 { COW_W } else { 0 };|re-fork of a CoW leaf drops its logical write permission"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    let generation = ((e \& GEN_MASK) + GEN_ONE) \& GEN_MASK;|    let generation = e \& GEN_MASK;|fork CoW mark keeps the generation (ABA: stale break CAS re-enables W)"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    if !shared {|    if !shared \|\| e \& W == 0 {|CoW fault writes a still-shared frame in place"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    if e \& (P \| U \| COW \| COW_W) != P \| U \| COW \| COW_W {|    if e \& (P \| U \| COW) != P \| U \| COW {|CoW fault makes a leaf without logical W writable"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    let r = e \& (P \| U \| SHARED \| HUGE \| G) == P \| U|    let r = e \& (P \| U \| HUGE \| G) == P \| U|fork CoW-marks a FLAG_SHARED (CAS/shm) leaf"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|        return RootSlot::Kernel(e);|        return RootSlot::Kernel(e \| U);|fork copies the kernel half user-accessible"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|        if i >= USER_SLOTS {|        if i >= KERNEL_HALF {|fork links a user mapping outside the two user slots"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    if level == 4 \&\& (i >= KERNEL_HALF \|\| e \& U == 0) {|    if level == 4 \&\& e \& U == 0 {|teardown releases a kernel-half slot"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|        return if e \& SHARED != 0 {|        return if e \& SHARED != 0 \&\& e \& W == 0 {|teardown frees a shared (shm) leaf frame as private"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    if e \& W == 0 \&\& e \& (P \| HUGE \| COW) == P \| COW {|    if e \& (P \| HUGE \| COW) == P \| COW {|teardown treats a writable private link as shared (subtree leaked)"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    if e \& P == 0 \|\| e \& HUGE != 0 {|    if e \& P == 0 {|teardown descends into a huge user mapping"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|    let r = entry \& !SHARED;|    let r = entry;|fork's private leaf copy keeps FLAG_SHARED (child frame treated as a cache alias)"
  "crates/hal/verus/fork_plan.rs|crates/hal/src/fork_plan.rs|if e \& COW_W != 0 { !0 } else { !W }|if e \& COW_W != 0 { !0 } else { !0 }|fork's eager copy of a read-only CoW leaf makes it writable"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    Ok(may_release(true, acked))|    Ok(may_release(true, true))|destroy_user_pml4 frees the tree without a shootdown"
  "crates/hal/verus/cowref_step.rs|crates/hal/src/cowref_step.rs|    if cur >= MAX_EXTRA {|    if cur > MAX_EXTRA {|CoW share count wraps past the ceiling (premature free)"
  "crates/hal/verus/cowref_step.rs|crates/hal/src/cowref_step.rs|    if cur == 0 {|    if cur <= 1 {|CoW put reports Last while another mapping remains (use-after-free)"
  "crates/hal/verus/cowref_step.rs|crates/hal/src/cowref_step.rs|    if idx >= len as u64 {|    if idx > len as u64 {|CoW count table indexed one past its end"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|        destroy_from(s2, t, lv, i + 1, dec)|        destroy_from(s2, t, lv, i + 2, dec)|CoW teardown walker skips every other entry (leaked references)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|            Teardown::Private(b) => destroy_from(s1, b, (lv - 1) as nat, 0, dec),|            Teardown::Private(b) => s1,|CoW teardown walker does not descend into a private subtree (orphan tables)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|                Some(c) => setc(s1, b, c),|                Some(c) => destroy_from(s1, b, (lv - 1) as nat, 0, dec),|CoW teardown frees a shared table another fork still links (use-after-free)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|            Teardown::Unshare(_b) => s1,|            Teardown::Unshare(b) => put(s1, b),|CoW teardown puts an uncounted shared leaf (count underflow)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|    setc(write(write(s, src, i, n), dst, i, n), n \& ADDR, ((s.cnt)(n \& ADDR) + 1) as u32)|    write(write(s, src, i, n), dst, i, n)|share_tree links the child without a cowref reference (table freed while linked)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|    setc(write(write(s, src, i, m), dst, i, m), m \& ADDR, ((s.cnt)(m \& ADDR) + 1) as u32)|    write(write(s, src, i, m), dst, i, m)|fork CoW-aliases a leaf without a cowref reference (frame freed while mapped)"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|    if acked { put(s1, old) }|    if acked { put(put(s1, old), old) }|CoW break drops the old frame's reference twice"
  "crates/hal/verus/cow_ledger.rs|crates/hal/src/cow_ledger_model.rs|if x == old { (s1.leak)(x) + 1 }|if x == old { (s1.leak)(x) }|unacknowledged CoW break forgets the old frame's reference (ledger drifts)"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|let r = (e & !W)|let r = (e & !0)|shared table link stays writable (child writes parent memory)"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|let r = (e & !TBL_SHARED)|let r = (e & !0)|adopted table link keeps the shared marker (double unshare)"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|(e & !(TBL_SHARED |(e & !(W |private table copy link keeps the shared marker"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|let r = (e & W == 0) && |let r = |marked writable link treated as shared"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|    } else if e & HUGE != 0 {|    } else if e & HUGE == 0 && false {|huge leaf pushed down as a shared table link"
  "crates/hal/verus/pt_share.rs|crates/hal/src/pt_share.rs|    if e & P == 0 {|    if e & W == 0 {|present read-only table link left unshared on copy"
  "crates/hal/verus/lapic_plan.rs|crates/hal/src/lapic_plan.rs|pub const APIC_EN: u64 = 1 << 11;|pub const APIC_EN: u64 = 1 << 10;|LAPIC enable writes EXTD instead of EN"
  "crates/hal/verus/lapic_plan.rs|crates/hal/src/lapic_plan.rs|Access::Mmio(base as usize + offset)|Access::Mmio(base as usize + offset + 4)|xAPIC MMIO register access misaligned"
  "crates/hal/verus/lapic_plan.rs|crates/hal/src/lapic_plan.rs|    dest << 24|    dest << 23|xAPIC IPI sent to the wrong destination APIC"
  "crates/hal/verus/privilege.rs|crates/hal/src/privilege.rs|pub const RFLAGS_ID: u64 = 1 << 21;|pub const RFLAGS_ID: u64 = 3 << 20;|user RFLAGS keep VIP"
  "crates/hal/verus/privilege.rs|crates/hal/src/privilege.rs|    gs_base.wrapping_sub(slots_lo) >= slots_bytes|    gs_base.wrapping_sub(slots_lo) > slots_bytes|paranoid entry runs on a user GS equal to the slot-range end"
  "crates/hal/verus/privilege.rs|crates/hal/src/privilege.rs|    rsp <= USER_MAX|    rsp <= USER_MAX + 4096|sysretq admits a user RSP past USER_MAX"
  "crates/hal/verus/dmaguard_step.rs|crates/hal/src/dmaguard_step.rs|    if t & forbid != 0 {|    if t & forbid != 0 && t != 3 {|frame tagged USER+DMA lets a further claim through"
  "crates/hal/verus/dmaguard_step.rs|crates/hal/src/dmaguard_step.rs|    let m = !(0b11u64 << shift);|    let m = !(0b01u64 << shift);|DMA tag survives free (frame stays DMA-pinned after reuse)"
  "crates/hal/verus/dmaguard_step.rs|crates/hal/src/dmaguard_step.rs|    if w >= words as u64 {|    if w > words as u64 {|DMA tag table indexed one past its end"
  "crates/hal/verus/context_slot.rs|crates/hal/src/context_slot.rs|    let top = end & !15;|    let top = end & !7;|context return slot loses 16-byte alignment"
  "crates/hal/verus/context_slot.rs|crates/hal/src/context_slot.rs|    let slot = top.checked_sub(16)?;|    let slot = top.checked_sub(8)?;|context return slot placed off the SysV entry alignment"
  "crates/hal/verus/smp_stack.rs|crates/hal/src/smp_stack.rs|    (base + pages * 4096 - 16) & !0xF|    (base + pages * 4096 - 8) & !0x7|AP stack top misaligned"
  "crates/hal/verus/serial_window.rs|crates/hal/src/serial_window.rs|.checked_add(8 * self.stride as u64)|.checked_add(7 * self.stride as u64)|UART window end may overflow"
  "crates/hal/verus/serial_window.rs|crates/hal/src/serial_window.rs|&& self.access <= self.stride|&& self.access <= 4|UART dword access straddles byte-stride registers"
  "crates/hal/verus/mitigation_policy.rs|crates/hal/src/mitigation_policy.rs|        verw: caps.md_clear && !immune_mds,|        verw: caps.md_clear,|VERW issued per ARCH_CAPABILITIES ignored (MDS_NO+TAA_NO parts pay, or policy drift)"
  "crates/hal/verus/mitigation_policy.rs|crates/hal/src/mitigation_policy.rs|    if prev == next {|    if prev != next {|cross-tenant switch skips IBPB/VERW/L1D barriers (residue leak)"
  "crates/hal/verus/mitigation_policy.rs|crates/hal/src/mitigation_policy.rs|(self.l1d as u8) << 2;|(self.l1d as u8) << 1;|stored policy loses the L1D flush bit"
  "crates/hal/verus/xstate_plan.rs|crates/hal/src/xstate_plan.rs|    if d2_ebx != XSAVE_AVX_OFFSET {|    if d2_ebx < XSAVE_AVX_OFFSET {|XSAVE enabled with the AVX component at a non-standard offset"
  "crates/hal/verus/xstate_plan.rs|crates/hal/src/xstate_plan.rs|        Some(end) if end <= area => Some(XCR0_MANAGED),|        Some(_end) => Some(XCR0_MANAGED),|XSAVE area overflows FxState (save writes past the buffer)"
  "crates/hal/verus/xstate_plan.rs|crates/hal/src/xstate_plan.rs|leaf1_ecx & AVX == 0 {|leaf1_ecx & AVX == 1 {|XCR0 AVX enabled on a CPU without AVX (#GP on xsetbv)"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|    offset.is_multiple_of(4) && offset >= 0x1000|    offset.is_multiple_of(4) && offset >= 0xFFC|ENA doorbell admits a control register"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|(ADMIN_QUEUE_DEPTH as usize - 1)) * ADMIN_ENTRY_SIZE|(ADMIN_QUEUE_DEPTH as usize)) * ADMIN_ENTRY_SIZE|ENA admin slot leaves its frame"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|pub const ENA_RING_DEPTH: usize = 256;|pub const ENA_RING_DEPTH: usize = 512;|ENA I/O slot leaves its frame"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    if off + 4 <= NVME_DOORBELL_WINDOW {|    if off <= NVME_DOORBELL_WINDOW {|NVMe doorbell straddles the window end"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|Ev::ResetAck { ok: reset_ok }|Ev::ResetAck { ok: true }|NVMe Drop treats a reset timeout as acknowledged"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    if !may_invalidate(s) {|    if false {|NVMe Drop frees DMA frames before the reset ack"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|Ev::Invalidate { ok: revoked }|Ev::Invalidate { ok: true }|NVMe Drop frees a pinned frame whose IOMMU revocation failed"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    if !pinned {|    if true {|NVMe Drop skips per-frame invalidation for pinned frames"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|        step(live, Ev::Submit)|        live|NVMe retirement forgets a command still outstanding at Drop"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|let idx = 2 * qid as u64 + completion as u64;|let idx = 2 * qid as u64;|NVMe completion doorbell aliases submission doorbell"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    if off + 4 <= NVME_DOORBELL_WINDOW {|    if off + 4 < NVME_DOORBELL_WINDOW {|NVMe refuses the last valid doorbell register"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|nlb: (pages * 8 - 1) as u16,|nlb: (pages * 8) as u16,|NVMe NLB reads one block past the bounce frames"
  "crates/hal/verus/pci_cfg.rs|crates/hal/src/pci_cfg.rs|(((dev & 0x1F) as u32) << 11)|(((dev & 0x3F) as u32) << 11)|PCI CONFIG_ADDRESS device field spills into the bus"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|    va < 0x0000_8000_0000_0000 |    va < 0x0001_0000_0000_0000 |INVPCID type 0 issued with a non-canonical address (#GP)"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|    } else if pcid == current {|    } else if pcid != 0 {|context flush of a foreign PCID by CR3 reload (stale translations)"
  "crates/hal/verus/tlb_plan.rs|crates/hal/src/tlb_plan.rs|    } else if c.pcide {|    } else if !c.pcide {|all-user flush with PCIDs reloads CR3 only (other PCIDs stale)"
  "crates/hal/verus/acpi_madt.rs|crates/hal/src/acpi_madt.rs|if entry_type == 0 && entry_len >= 8 {|if entry_type == 0 && entry_len >= 4 {|MADT LAPIC entry over-read"
  "crates/hal/verus/acpi_root.rs|crates/hal/src/acpi_root.rs|} else if n > cap {|} else if n >= cap {|SDT rejects valid exact-cap length"
  "crates/hal/verus/acpi_root.rs|crates/hal/src/acpi_root.rs|Some((table.len() - SDT_HDR) / width)|Some(0)|root table silently omits complete entries"
  "crates/hal/verus/acpi_root.rs|crates/hal/src/acpi_root.rs|Some((table.len() - SDT_HDR) / width)|None|root table rejects valid signature and length"
  "crates/hal/verus/acpi_root.rs|crates/hal/src/acpi_root.rs|i >= (table.len() - SDT_HDR) / width|i > (table.len() - SDT_HDR) / width|root entry accepts index past final complete record"
  "crates/hal/verus/acpi_root.rs|crates/hal/src/acpi_root.rs|v \|= (table[at + k] as u64) << (8 * k as u64);|v \|= (table[at] as u64) << (8 * k as u64);|root address repeats low byte in every slot"
  "crates/hal/verus/acpi_madt.rs|crates/hal/src/acpi_madt.rs|    if (flags & 0x3) != 0 && topo.cpu_count < MAX_CPUS {|    if (flags & 0x3) != 0 && topo.cpu_count <= MAX_CPUS {|MADT CPU table overflow"
  "crates/hal/verus/acpi_madt.rs|crates/hal/src/acpi_madt.rs|if entry_len < 2 \|\| entry_len > total_len - offset {|if entry_len < 2 {|MADT entry past table end"
  "crates/hal/verus/dmar_parse.rs|crates/hal/src/dmar_parse.rs|if d.reg_base != 0 && d.reg_base & 0xfff == 0 {|if d.reg_base & 0xfff == 0 {|DMAR records a zero remapping base"
  "crates/hal/verus/dmar_parse.rs|crates/hal/src/dmar_parse.rs|&& r.base <= r.limit {|{|DMAR records an inverted RMRR"
  "crates/hal/verus/dmar_parse.rs|crates/hal/src/dmar_parse.rs|path[i] = (d & 0x1f, f & 0x7);|path[i] = (d & 0x3f, f & 0x7);|DMAR scope device field unmasked"
  "crates/hal/verus/dmar_parse.rs|crates/hal/src/dmar_parse.rs|if len >= 8 && hops <= MAX_PATH && n < MAX_SCOPES {|if hops <= MAX_PATH && n < MAX_SCOPES {|DMAR records a zero-hop scope"
  "crates/hal/verus/ivrs_parse.rs|crates/hal/src/ivrs_parse.rs|if base != 0 && base & 0x3fff == 0 && len >= hdr {|if base & 0x3fff == 0 && len >= hdr {|IVRS records a zero IOMMU base"
  "crates/hal/verus/ivrs_parse.rs|crates/hal/src/ivrs_parse.rs|    if start <= end && h.range_count < MAX_RANGES {|    if h.range_count < MAX_RANGES {|IVRS records an inverted DeviceID range"
  "crates/hal/verus/ivrs_parse.rs|crates/hal/src/ivrs_parse.rs|size != 0 && size - 1 <= u64::MAX - base {|size != 0 {|IVMD limit overflows"
  "crates/hal/verus/ivrs_parse.rs|crates/hal/src/ivrs_parse.rs|                if devs.start <= devs.end {|                if true {|IVMD records an inverted DeviceID range"
  "crates/hal/verus/lapic_plan.rs|crates/hal/src/lapic_plan.rs|(Access::Mmio(base as usize + 0x310), hi as u64)|(Access::Mmio(base as usize + 0x300), hi as u64)|xAPIC IPI triggers before the destination is written"
  "crates/hal/verus/lapic_plan.rs|crates/hal/src/lapic_plan.rs|(Access::Msr(0x830), v)], 1)|(Access::Msr(0x830), v)], 2)|x2APIC IPI sent twice"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|if a == 0 { None } else { Some(a & !0xfff) }|if a == 0 { None } else { Some(a & !0x7ff) }|NVMe PRP gate checks a misaligned page"
  "crates/hal/verus/pci_cfg.rs|crates/hal/src/pci_cfg.rs|(0xC000 << 16)|(0xE000 << 16)|MSI-X enable sets a reserved bit"
  "crates/hal/verus/pci_cfg.rs|crates/hal/src/pci_cfg.rs|(addr as u32 & !0xF)|(addr as u32 & !0x7)|BAR program clobbers the type nibble"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|(dw2 >> 16) as u16 != sqid|(dw2 >> 16) as u16 != (dw2 >> 16) as u16|NVMe CQE from another queue completes the command"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|        (0, !phase)|        (0, phase)|NVMe CQ wrap keeps the stale phase"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    (tail % NVME_QUEUE_DEPTH) as usize * 64|    0|NVMe SQ writes every command to slot zero"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|    (head % NVME_QUEUE_DEPTH) as usize * 16|    0|NVMe CQ polls only slot zero"
  "crates/hal/verus/nvme_plan.rs|crates/hal/src/nvme_plan.rs|        CqeVerdict::Done((dw3 >> 17) as u16)|        CqeVerdict::Stray|NVMe discards a matching ready completion as stray"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|    owned && (id as usize) < ENA_RING_DEPTH|    (id as usize) < ENA_RING_DEPTH|ENA completion for a slot the device does not own is accepted (double completion)"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|        && n <= BUF_SIZE|        && true|ENA RX length exceeds the posted buffer"
  "crates/hal/verus/ena_slots.rs|crates/hal/src/ena_slots.rs|(id / 64, 1u64 << (id % 64) as u64)|(id / 64, 0)|ENA ownership bit is empty"
  "crates/hal/verus/trap_plan.rs|crates/hal/src/trap_plan.rs|pub const GATE_TYPE_ATTR: u8 = 0x8E;|pub const GATE_TYPE_ATTR: u8 = 0xEE;|IDT gate reachable from ring 3 (DPL 3)"
  "crates/hal/verus/trap_plan.rs|crates/hal/src/trap_plan.rs|    ist & 0x7|    ist & 0xF|IDT gate IST index spills into reserved bits"
  "crates/hal/verus/trap_plan.rs|crates/hal/src/trap_plan.rs|        \| (0x89u64 << 40)|        \| (0x8Bu64 << 40)|TSS descriptor marked busy"
  "crates/hal/verus/highhalf_plan.rs|crates/hal/src/highhalf_plan.rs|    if rva as u64 + 8 > size_of_image as u64 {|    if rva as u64 > size_of_image as u64 {|DIR64 relocation slot straddles the image end"
  "crates/hal/verus/highhalf_plan.rs|crates/hal/src/highhalf_plan.rs|v - base < size|v - base <= size|relocation moves the pointer one past the image"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|    supported && tries < RDRAND_TRIES|    tries < RDRAND_TRIES|RDRAND executed without CPUID support (#UD)"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|    if ok { Some(val|    if true { Some(val|CF=0 (invalid) RDRAND value seeds the CSPRNG"
  "crates/hal/verus/rng_plan.rs|crates/hal/src/rng_plan.rs|(tsc << 17) \| (tsc >> 47)|(tsc << 17) \| (tsc >> 46)|TSC mix is not a rotation"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|    let cow_ok = shift == 12|    let cow_ok = false \&\& shift == 12|logically writable read-only CoW leaf incorrectly denied"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|        } else if !via {|        } else if !via \&\& write {|huge user leaf rejects a permitted read"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|    if table == 0 {|    if table == 0 \|\| !write {|read walk rejects valid next-level table"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|        // At level 1 bit 7 is PAT, not a huge-page marker.|        if entry \& HUGE != 0 { return Step::Deny; }|ordinary read denied on PAT-tagged 4 KiB leaf"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|    let required = P \| U \| if write|    let required = P \| if write|usercopy walk passes a supervisor-only entry"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|entry \& required == required \&\& !via {|entry \& required == required {|write allowed through a lazily shared fork table"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|        return if shift == 39 {|        return if false {|PS bit at PML4 accepted as a leaf"
  "crates/hal/verus/uaccess_walk.rs|crates/hal/src/uaccess_walk.rs|    let cow_ok = shift == 12 \&\& write \&\& entry \& (COW \| COW_W) == COW \| COW_W;|    let cow_ok = shift == 12 \&\& write \&\& entry \& COW == COW;|write to a CoW leaf without logical write permission"
  "crates/hal/verus/mm_plan.rs|crates/hal/src/mm_plan.rs|page.saturating_add(PAGE)|page.wrapping_add(PAGE)|reserved-heap check wraps at the top page"
  "crates/hal/verus/mm_plan.rs|crates/hal/src/mm_plan.rs|offset <= PAGE as usize - 8|offset <= PAGE as usize|vvar store crosses the page end"
  "crates/hal/verus/mm_plan.rs|crates/hal/src/mm_plan.rs|    addr % PAGE == 0|    addr % 2048 == 0|misaligned frame admitted"
  "crates/hal/verus/mm_plan.rs|crates/hal/src/mm_plan.rs|    start < end \&\& page < end|    page < end|empty reserved range treated as overlapping"
  "crates/hal/verus/protect_plan.rs|crates/hal/src/protect_plan.rs|(flags, 0, true)|(flags, 0, false)|mprotect makes a shared CAS leaf writable instead of breaking it"
  "crates/hal/verus/protect_plan.rs|crates/hal/src/protect_plan.rs|            (l \| soft, false)|            (l \| soft \| FLAG_WRITABLE, false)|mprotect sets hardware W on every rewritten leaf"
  "crates/hal/verus/protect_plan.rs|crates/hal/src/protect_plan.rs|        } else if e \& FLAG_COW != 0 {|        } else if false {|mprotect gives a fork-CoW leaf hardware W"
  "crates/hal/verus/protect_plan.rs|crates/hal/src/protect_plan.rs|                (e \& (FLAG_COW \| COW_GEN_MASK)) \| w,|                w,|mprotect drops the CoW mark of a forked leaf"
  "crates/hal/verus/protect_plan.rs|crates/hal/src/protect_plan.rs|if e \& (FLAG_SHARED \| FLAG_SHM) == FLAG_SHARED \&\& flags|if e \& FLAG_SHM == FLAG_SHM \&\& flags|CAS-vs-shm classification of shared leaves inverted"
  "crates/hal/verus/debugreg.rs|crates/hal/src/debugreg.rs|(1 << 13);|(1 << 12);|DR7 with GD (general detect) armed reported as disarmed"
  "crates/hal/verus/debugreg.rs|crates/hal/src/debugreg.rs|    dr7 \& DR7_ENABLE_MASK == 0|    dr7 \& DR7_ENABLE_MASK \& 0x0f == 0|DR7 with G2/G3 or L2/L3 armed reported as disarmed"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    !was_present |    was_present |frame released after an unacknowledged TLB shootdown"
  "crates/hal/verus/frame_bump.rs|crates/hal/src/frame_bump.rs|    if *len < needed {|    if *len + 1 < needed {|bump path issues past the end of its region"
  "crates/hal/verus/frame_bump.rs|crates/hal/src/frame_bump.rs|    if lo <= addr \&\& addr < *start |    if addr < *start |coalesce takes back a reserved frame below the region's issued range"
  "crates/hal/verus/frame_bump.rs|crates/hal/src/frame_bump.rs|    stack[i] = stack[n];|    stack[i] = stack[0];|coalesce swap-remove duplicates a recycled frame"
  "crates/hal/verus/frame_bump.rs|crates/hal/src/frame_bump.rs|        *len += PAGE;|        *len += 2 * PAGE;|give-back grows the region past its end"
  "crates/hal/verus/frame_scrub.rs|crates/hal/src/frame_scrub.rs|        s.scrub(a);|        if i > 0 { s.scrub(a); }|first issued frame exposed unscrubbed"
  "crates/hal/verus/frame_scrub.rs|crates/hal/src/frame_scrub.rs|        s.scrub(a);|        s.scrub(a); s.scrub(a);|issued frame scrubbed twice"
  "crates/hal/verus/frame_scrub.rs|crates/hal/src/frame_scrub.rs|        s.scrub(a);|        s.scrub(a); if i + 1 == count { s.scrub(a + PAGE); }|scrubber also writes the first unissued frame"
  "crates/hal/verus/frame_scrub.rs|crates/hal/src/frame_scrub.rs|        let a = head + i * PAGE;|        let a = head + i;|scrub of a multi-frame span zeroes the wrong frames"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    if *used >= limit {|    if *used > limit {|charge admitted at memory.max (usage exceeds limit)"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    *used += 1;|    *used += 0;|admitted frame not counted against memory.max"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    if *used >= limit {|    if *used > limit {|charge admitted at memory.max (usage exceeds limit)"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    *used += 1;|    *used += 0;|admitted frame not counted against memory.max"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    cm[word] = w \| (1u64 << shift);|    cm[word] = w;|charged frame left out of the charge map (memory.current drifts from resident frames)"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    if !admit(used, limit) {|    if !admit(used, u64::MAX) {|charge map admits past memory.max"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    if (w >> shift) \& 1 == 1 {|    if false {|already-charged frame counted twice"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    if (w >> shift) \& 1 == 0 {|    if false {|free of an uncharged frame drops a charge"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|    cm[word] = c;|    cm[word] = w;|uncharge leaves the frame's bit set (charge outlives the free)"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|LStep::SetLimit(x) => (u, x, if u >= x { u } else { x }),|LStep::SetLimit(x) => (u, x, x),|race: memory.max lowered below usage claimed to bound usage"
  "crates/hal/verus/frame_charge.rs|crates/hal/src/frame_charge.rs|LStep::Charge => (if u < limit { (u + 1) as nat } else { u }, limit, cap),|LStep::Charge => ((u + 1) as nat, limit, cap),|race: charge admitted at memory.max"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    if c >= limits[d as usize] {|    if c > limits[d as usize] {|tenant charge admitted at its memory.max"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    if c >= limits[d as usize] {|    if c >= limits[1] {|tenant charge gated by another tenant's memory.max"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    counts[d as usize] = c + 1;|    counts[1] = counts[1] + 1;|charge booked to another tenant (cross-tenant accounting)"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    owner[i] = d;|    owner[i] = 1;|frame owned by the wrong tenant (free uncharges another tenant)"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    if owner[i] != 0 {|    if false {|already-charged frame charged to a second tenant"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    owner[i] = 0;|    owner[i] = d;|uncharged frame stays owned (charge outlives the free)"
  "crates/hal/verus/charge_domain.rs|crates/hal/src/charge_domain.rs|    counts[d as usize] = counts[d as usize] - 1;|    counts[d as usize] = counts[d as usize];|free does not uncharge the owning tenant"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        if !issued \|\| s.bits.contains(f) { s }|        if s.bits.contains(f) { s }|bitmap free accepts a never-issued (fresh) frame"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        Alloc { bitmap_on: true, bits: s.stack, stack: Set::empty(), ..s }|        Alloc { bitmap_on: true, bits: s.stack, ..s }|bitmap migration leaves frames on the recycled stack too"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|            bits: s.bits.remove(f),|            bits: s.bits,|alloc issues a bitmap frame without clearing its bit"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|            zeroed: s.zeroed.insert(f),|            zeroed: s.zeroed,|recycled frame exposed without scrub"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        if s.stack.contains(f) \|\| !issued {|        if !issued {|stack-mode double free of a recycled frame"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        Life { deferred: l.deferred.insert(f), ..l }|        Life { a: free(l.a, f, stack_full, full), ..l }|owner free of a DMA-pinned frame is not deferred"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|            Life { extra: l.extra.remove(f), ..l }|            Life { a: free(l.a, f, stack_full, full), extra: l.extra.remove(f), ..l }|last-but-one CoW put frees the still-mapped frame"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|    if !ok \|\| !l.a.live.contains(f) \|\| l.extra.contains_key(f) {|    if !ok \|\| !l.a.live.contains(f) {|dma_pin accepts a user-mapped (CoW-shared) frame"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|    if !ok \|\| !l.a.live.contains(f) \|\| l.pins.contains_key(f) {|    if !ok \|\| l.pins.contains_key(f) {|cowref share of a frame that is not issued-live"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        let cleared = Life { pins: l.pins.remove(f), deferred: l.deferred.remove(f), ..l };|        let cleared = Life { pins: l.pins.remove(f), ..l };|final unpin leaves a stale deferred mark"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|        if l.deferred.contains(f) { gated_free(cleared, f, stack_full, full) } else { cleared }|        cleared|final unpin drops the deferred free"
  "crates/hal/verus/frame_compose.rs|crates/hal/src/frame_compose.rs|            Life { extra: l.extra.insert(f, (l.extra[f] - 1) as nat), ..l }|            Life { extra: l.extra.remove(f), ..l }|put on a multiply-shared frame drops all sharers"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|        Ev::RawLoad(r) => r == kernel \|\| r == s.cur,|        Ev::RawLoad(r) => true,|raw CR3 load of an unnoted tenant root"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|    &&& forall\|i: int\| 0 <= i < SLOTS && keep(snap@[i], cur, last, kernel) ==> plan@[i].is_none()|    &&& true|prune may rewrite a slot holding a kept root"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|        Ev::Begin(r) => Cpu { last: r, pc: Pc::Begun(r), ..s },|        Ev::Begin(r) => Cpu { pc: Pc::Begun(r), ..s },|note publishes without recording last first"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|        Ev::Cas(j) => if s.slots[j] == 0 {|        Ev::Cas(j) => if true {|note overwrites an occupied slot instead of CAS from 0"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|            ovf: if clear { false } else { s.ovf },|            ovf: false,|prune drops overflow without placing kept roots"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|        Ev::Entry => s.pc == Pc::Idle && s.published,|        Ev::Entry => s.pc == Pc::Idle,|entry stub loads a pair not republished after a root load"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|            cur: r, cached: s.cached.insert(r), published: s.published && r == s.cur, ..s|            cur: r, cached: s.cached.insert(r), ..s|raw kernel-root load without sync_cr3_pair keeps the stale pair"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|        Ev::Publish => Cpu { pair: s.cur, published: true, ..s },|        Ev::Publish => Cpu { pair: s.last, published: true, ..s },|publish_cr3_pair publishes the last noted root, not the live one"
  "crates/hal/verus/rootset_note.rs|crates/hal/src/rootset_note.rs|            Cpu { cur: r, cached: s.cached.insert(r), pc: Pc::Idle, published: false, ..s }|            Cpu { cur: r, cached: s.cached.insert(r), pc: Pc::Idle, ..s }|switch_pml4 load keeps the previous root's pair published"
  "crates/hal/verus/usercopy_remap.rs|crates/hal/src/usercopy_remap.rs|        Ev::Ack => !s.pinned,|        Ev::Ack => true,|shootdown acked by a pinned copier (handle_ipi ignores PINNED)"
  "crates/hal/verus/usercopy_remap.rs|crates/hal/src/usercopy_remap.rs|        Ev::Release(f) => s.acked.contains(f),|        Ev::Release(f) => s.acked.contains(f) \|\| s.pending.contains(f),|frame released before its shootdown ack (may_release ignores acked)"
  "crates/hal/verus/usercopy_remap.rs|crates/hal/src/usercopy_remap.rs|        Ev::PinBegin(w) => !s.pinned && w.subset_of(s.mapped),|        Ev::PinBegin(w) => !s.pinned,|walk validates a span that is not mapped"
  "crates/hal/verus/usercopy_remap.rs|crates/hal/src/usercopy_remap.rs|        Ev::Access(f) => s.pinned && s.walked.contains(f),|        Ev::Access(f) => s.walked.contains(f),|copy runs outside the usercopy pin"
  "crates/hal/verus/usercopy_remap.rs|crates/hal/src/usercopy_remap.rs|        Ev::Unmap(f) => St { mapped: s.mapped.remove(f), pending: s.pending.insert(f), ..s },|        Ev::Unmap(f) => St { mapped: s.mapped.remove(f), acked: s.acked.insert(f), ..s },|unmap treats the frame as acked without a shootdown"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|        let sw = needs_swap(c, s1.gs);|        let sw = s.ring3;|NMI swapgs decided from saved CS, not GS MSR (NMI before syscall swapgs)"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|    let s1 = if sv.swapped { swapgs(b) } else { b };|    let s1 = b;|NMI exit skips the paranoid swapgs back"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|        let restore = if s.cr3 \& USER_ROOT_BIT != 0 { uslot(c) } else { 0 };|        let restore = 0u64;|NMI exit does not restore the interrupted user CR3"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|        Cpu { ring3: false, ..b }|        Cpu { ring3: false, ..swapgs(b) }|IRQ exit to Ring 0 swaps GS"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|    !(c.lo <= gs \&\& gs < c.lo + c.bytes)|    !(c.lo <= gs \&\& gs <= c.lo + c.bytes)|model swap decision diverges from privilege::paranoid_needs_swapgs"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|    v < USER_MAX \&\& needs_swap(c, v)|    v < USER_MAX|user GS admitted inside the entry-slot range"
  "crates/hal/verus/entry_nest.rs|crates/hal/src/entry_nest.rs|    else { swapgs(write_cr3_if(write_cr3_if(swapgs(s0), kslot(c)), uslot(c))) }|    else { write_cr3_if(write_cr3_if(swapgs(s0), kslot(c)), uslot(c)) }|syscall exit omits the final swapgs"
  "crates/hal/verus/usercopy_ac.rs|crates/hal/src/usercopy_ac.rs|                    ac = false;|                    ac = ac;|wrapper leaves SMAP open after the copy"
  "crates/hal/verus/usercopy_ac.rs|crates/hal/src/usercopy_ac.rs|    let handler_ac = if smap { false } else { ac };|    let handler_ac = ac;|trap entry runs handlers with AC set"
  "crates/hal/verus/usercopy_ac.rs|crates/hal/src/usercopy_ac.rs|                    ac = restored;|                    ac = true;|fault recovery returns with a forced AC instead of the saved flags"
  "crates/hal/verus/usercopy_ac.rs|crates/hal/src/usercopy_ac.rs|                    rax = -EFAULT;|                    rax = 0;|recovered fault reports success"
  "crates/hal/verus/frame_stack.rs|crates/hal/src/frame_stack.rs|    if contains(stack, *len, addr) |    if false |recycled stack accepts a double free"
  "crates/hal/verus/kpti_plan.rs|crates/hal/src/kpti_plan.rs|    let end = (stop + OFF) \& !OFF;|    let end = stop \& !OFF;|KPTI span drops the last partial page"
  "crates/kernel/verus/clock_resync.rs|crates/kernel/src/clock_resync.rs|    src_lag.wrapping_add(now_ns.wrapping_sub(frozen_ns))|    src_lag.wrapping_add(now_ns.wrapping_sub(frozen_ns) / 2)|thaw counts only part of the frozen interval (clock jumps forward)"
  "crates/kernel/verus/clock_resync.rs|crates/kernel/src/clock_resync.rs|    host_ns.wrapping_sub(mono_lag)|    host_ns.wrapping_sub(mono_lag).wrapping_add(1)|guest clock drifts from host timeline"
  "crates/kernel/verus/clock_resync.rs|crates/kernel/src/clock_resync.rs|    mono_ns.wrapping_sub(guest)|    guest.wrapping_sub(mono_ns)|imported clone's clock runs from the wrong origin"
  "crates/kernel/verus/clock_resync.rs|crates/kernel/src/clock_resync.rs|    mono_ns.wrapping_sub(guest)|    mono_ns.wrapping_sub(guest).wrapping_add(1)|imported clone resumes off its exported clock"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|    } else if word / HOLDERS == tenant \&\& n < HOLDERS - 1 {|    } else if n < HOLDERS - 1 {|core_claim admits a second tenant onto an owned core"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|    else if w / HOLDERS == t \&\& w % HOLDERS < HOLDERS - 1 { Some((w + 1) as u64) }|    else if w % HOLDERS < HOLDERS - 1 { Some((w + 1) as u64) }|claim protocol lets two tenants share an SMT core"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|if w % HOLDERS <= 1 { 0 } else { (w - 1) as u64 }|if w % HOLDERS <= 1 { 0 } else { w }|release leaves a stale holder (core never frees)"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|        Ev::Enter(t) => i > 0 \&\& evs[i - 1] == Ev::Gate(t) \&\& t != NO_TENANT,|        Ev::Enter(t) => t != NO_TENANT,|a Ring 3 entry path that skips ring3_gate"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|fenced: t, user: c.user|fenced: c.fenced, user: c.user|ring3_gate claims the core but skips the IBPB/VERW fence"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|    let claim = held != want;|    let claim = held == NO_TENANT;|ring3_gate keeps a claim for the previous tenant"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|            (GateCpu { held: NO_TENANT, want: g.want, ph: Ph::Kern }, Some(release_spec(word)))|            (GateCpu { held: NO_TENANT, want: g.want, ph: Ph::Kern }, None)|outermost ring3_exit (idle/lease end) drops HELD but leaves the core claimed"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|            if g.held != NO_TENANT {|            if false {|production gate_word_step exit leaves the core claimed"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|        Ph::Claim => match core_claim(word, g.want) {|        Ph::Claim => match Some(g.want * HOLDERS + 1) {|production gate claims the core without checking the sibling owner"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|        Ph::Fence => GateCpu {|        Ph::Fence \| Ph::Claim => GateCpu {|production gate mints its token without the fence step"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|(Act::Enter, Ph::Ready) =>|(Act::Enter, Ph::Fence) =>|Ring 3 entered after the claim but before the IBPB/VERW fence"
  "crates/hal/verus/coresched.rs|crates/hal/src/coresched.rs|(Act::Trap, Ph::User) => upd(s, c, Hw { user: NO_TENANT, ph: Ph::Kern, ..h }),|(Act::Trap, Ph::User) => upd(s, c, Hw { ph: Ph::Kern, ..h }),|preempt/IPI trap re-gates while the CPU still counts as in Ring 3"
  "crates/hal/verus/coresched.rs|crates/hal/src/mitigation_policy.rs|    if prev == next {|    if true {|gate fence (enter_tenant) issues no barriers on a tenant change"
  "crates/hal/verus/hwcap.rs|crates/hal/src/hwcap.rs|    if cr4 \& CR4_FSGSBASE != 0 {|    if cr4 \& 1 != 0 {|AT_HWCAP2 FSGSBASE reported from the wrong CR4 bit"
  "crates/hal/verus/rtc.rs|crates/hal/src/rtc.rs|    (v >> 4) * 10 + (v \& 0x0f)|    (v >> 4) * 16 + (v \& 0x0f)|CMOS BCD decoded as hex"
  "crates/hal/verus/memtype.rs|crates/hal/src/memtype.rs|            } else if a < t {|            } else if a > t {|overlapping MTRRs resolve to the weaker memory type"
  "crates/hal/verus/kstack.rs|crates/hal/src/kstack.rs|    rsp >= g \&\& rsp - g < PAGE as u64 + GUARD_SLACK|    rsp + 1 >= g \&\& rsp - g < PAGE as u64 + GUARD_SLACK|stack-overflow guard check underflows on rsp just below the guard"
  "crates/hal/verus/kstack.rs|crates/hal/src/kstack.rs|    if base % PAGE as u64 != 0 {|    if base % 8 != 0 {|boot stack RSP misaligned at the call (SysV ABI) / stack straddles the guard"
  "crates/hal/verus/e1000_ring.rs|crates/hal/src/e1000_ring.rs|    (i + 1) % RING_LEN|    i + 1|descriptor ring index runs off the end of the ring"
  "crates/hal/verus/uart_tx.rs|crates/hal/src/uart_tx.rs|(true, TX_FIFO - 1)|(true, TX_FIFO)|COM1 writer overruns the 16-byte TX FIFO"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|            Op::Close => (EMPTY, TAKEN),|            Op::Close => (TAKEN, EMPTY),|closed host-key slot can be reopened for a late set"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|            Op::TakeWipe => (BUSY, TAKEN),|            Op::TakeWipe => (BUSY, EMPTY),|wiped key slot becomes available for replacement"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|    } else if count < max {|    } else if count <= max {|memory region table written one past its end"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|    if desc_min > map_size - off {|    if desc_min > map_size {|UEFI descriptor read past the end of the memory map"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|if map_size > buf_len |if map_size > buf_len * 2 |firmware map_size larger than MEMORY_MAP_BUF read out of bounds"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|    if pages > (u64::MAX - start) / PAGE_SIZE {|    if pages > u64::MAX / PAGE_SIZE {|usable region end wraps past 2^64"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|start % PAGE_SIZE != 0 {|start % 8 != 0 {|unaligned UEFI region reaches the frame allocator"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|    if n > MAX_CONFIG_TABLES {|    if n > MAX_CONFIG_TABLES + 1 {|config-table count not capped"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|} else if kind == CFG_ACPI20 && v2 == 0 {|} else if kind == CFG_ACPI20 {|later ACPI 2.0 entry overrides the first"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|let null = addr == 0;|let null = addr == 1;|null config-table pointer reported as the RSDP"
  "crates/hal/verus/boot.rs|crates/hal/src/boot.rs|    if v2 != 0 {|    if v1 == 0 \&\& v2 != 0 {|ACPI 1.0 RSDP preferred over 2.0"
  "crates/kernel/verus/reach.rs|crates/kernel/src/reach.rs|    caller.ns == 0 |    caller.ns < 2 |tenant namespace 1 reaches every process"
  "crates/kernel/verus/reach.rs|crates/kernel/src/reach.rs|caller.pid == parent,|parent != 0,|orphaned zombie visible to other tenants"
  "crates/kernel/verus/reach.rs|crates/kernel/src/reach.rs|        Some(Reached { pid: target.pid })|        Some(Reached { pid: caller.pid })|reach token admits the caller pid"
  "crates/kernel/verus/reach.rs|crates/kernel/src/reach.rs|    if may_reach(caller, target) {|    if true {|reach token minted without the policy"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    if !acked |    if false |unmap reclaims a frame after an unacknowledged shootdown"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    if !acked \|\| entry \& (FLAG_PRESENT \| FLAG_PROT_NONE) == 0 {|    if !acked \|\| entry \& FLAG_PRESENT == 0 {|munmap of a PROT_NONE leaf leaks its frame"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    ok \&\& leaf_root == ack_root \&\& leaf_seq < ack_seq|    ok \&\& leaf_seq < ack_seq|flush for another root retires a stale leaf"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    ok \&\& leaf_root == ack_root \&\& leaf_seq < ack_seq|    ok \&\& leaf_root == ack_root \&\& leaf_seq <= ack_seq|equal saturated tickets permit stale frame reuse"
  "crates/hal/verus/tlb_retire.rs|crates/hal/src/tlb_retire.rs|    ok \&\& leaf_root|    leaf_root|stale leaf retired by an unacknowledged flush"
  "crates/kernel/verus/snapshot_reader.rs|crates/kernel/src/snapshot_reader.rs|                if rest.len() >= before {|                if false {|records loop accepts a record that consumes nothing (allocation unbounded by input)"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|    } else if tag == 1 \&\& rest >= DIGEST_BYTES {|    } else if tag == 1 \&\& rest + 1 >= DIGEST_BYTES {|orphan digest read past the end of the table"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if left < PG { left } else { PG }|    if left <= PG { PG } else { PG }|orphan tail page written past the file length"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if n > budget { None } else { Some(budget - n) }|    if n > budget + 1 { None } else { Some(budget - n) }|orphan quota budget underflows (quota bypass)"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if n > budget { None } else { Some(budget - n) }|    if n > budget { None } else { Some(budget) }|orphan bytes never charged to the import budget"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|    } else if v == 1 {|    } else if v <= 2 {|flag word 2 accepted as true"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|parent < nprocs as u64 && vpid != 0 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64|    parent <= nprocs as u64 && vpid != 0 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64|zombie parent index one past the process table"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|parent < nprocs as u64 && vpid != 0 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64|    parent < nprocs as u64 && vpid <= i32::MAX as u64 && status <= u32::MAX as u64|zombie with vpid 0 accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|OBJ_PIPE => c == 0,|        OBJ_PIPE => true,|pipe object with nonzero reserved word accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|OBJ_EVENT => empty && a < u64::MAX,|        OBJ_EVENT => empty,|eventfd counter u64::MAX accepted (write overflow)"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|OBJ_ORPHAN => a <= MAX_MODE && b == 0 && c == 0,|        OBJ_ORPHAN => b == 0 && c == 0,|orphan mode beyond 0o7777 accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|flags < 32 && flags / 4 <= 4 && off <= i64::MAX as u64|    flags < 32 && off <= i64::MAX as u64|file access mode above 4 accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|let aligned = start % pg == 0 && end % pg == 0 && file_off % pg == 0 && start < end;|    let aligned = start % pg == 0 && end % pg == 0 && file_off % pg == 0 && start <= end;|empty shm mapping accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|SHM_FILE => x < nfiles as u64,|        SHM_FILE => x <= nfiles as u64,|shm file index one past the file table"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|    vs <= start \&\& end <= ve|    vs <= start|shm mapping extends past its VMA"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|n_word == nact as u64 && len == (STATE_WORDS + 4 * nact) * 8|    n_word == nact as u64 && len >= (STATE_WORDS + 4 * nact) * 8|state blob with trailing bytes accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if body % rec != 0 {|    if body % rec > 1 {|partial thread record accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if k > MAX_IMAGE_THREADS {|    if k > MAX_IMAGE_THREADS + 1 {|thread count above MAX_IMAGE_THREADS accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|if has_prev { prev < i } else { true }|if has_prev { prev <= i } else { true }|duplicate shm page index accepted"
  "crates/kernel/verus/image_parse.rs|crates/kernel/src/image_parse.rs|let in_table = fd < max as u64;|let in_table = fd <= max as u64;|fd slot one past the table"
  "crates/kernel/verus/cas_admit.rs|crates/kernel/src/cas_admit.rs|            if same_bytes(e, data) {|            if true {|CAS intern aliases distinct bytes on a digest collision (cross-tenant)"
  "crates/kernel/verus/cas_admit.rs|crates/kernel/src/cas_admit.rs|        if a[i] != b[i] {|        if a[i] != b[i] \&\& i > 0 {|same_bytes ignores the first byte (collision dedup aliases)"
  "crates/kernel/verus/cas_admit.rs|crates/kernel/src/cas_admit.rs|data.len() <= max - total {|data.len() <= max {|CAS cache grows past its byte budget"
  "crates/kernel/verus/cas_acl.rs|crates/kernel/src/cas_acl.rs|        Slot::Tenant(u) => u == t, // exec|        Slot::Tenant(_u) => true, // exec|CAS lookup returns another tenant's private blob"
  "crates/kernel/verus/cas_acl.rs|crates/kernel/src/cas_acl.rs|        Some(t) => Slot::Tenant(t),|        Some(_t) => Slot::Public,|private intern stored in the shared public slot (cross-tenant dedup oracle)"
  "crates/kernel/verus/cas_acl.rs|crates/kernel/src/cas_acl.rs|        Slot::Tenant(u) => Slot::Tenant(u), // pool|        Slot::Tenant(_u) => Slot::Public, // pool|private interns charged to the shared pool (Full reveals other tenants' usage)"
  "crates/kernel/verus/cas_acl.rs|crates/kernel/src/cas_acl.rs|    (Slot::Public, home(who))|    (Slot::Public, Slot::Tenant(0))|intern probes tenant 0's private slot (another tenant's blobs observable)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    let (pu, ps) = last[d];|    let (pu, ps) = last[0];|cpu.stat clamped by another tenant's last-reported value (shared slot)"
  "crates/kernel/verus/cpu_acct.rs|crates/kernel/src/cpu_acct.rs|    if d >= last.len() {|    if d > last.len() {|cpu.stat slot index unchecked (out-of-range domain)"
  "crates/kernel/verus/proc_target.rs|crates/kernel/src/proc_target.rs|        Who::Pid(n) => n == me, // exec|        Who::Pid(_n) => true, // exec|/proc/<other pid>/... opens another process's (or tenant's) entries"
  "crates/kernel/verus/proc_target.rs|crates/kernel/src/proc_target.rs|        Who::Bad => false,      // exec|        Who::Bad => true,      // exec|/proc/<junk>/... treated as the reader's own entry"
  "crates/kernel/verus/destroy_plan.rs|crates/kernel/src/destroy_plan.rs|    [Kind::Mounts, Kind::DmaGrants]|    [Kind::Mounts, Kind::Mounts]|tenant destroy releases mounts twice and never its DMA grants"
  "crates/kernel/verus/destroy_plan.rs|crates/kernel/src/destroy_plan.rs|        1 => Some(Kind::DmaGrants),|        1 => Some(Kind::Mounts),|destroy row cell 1 read as mounts (DMA residue reported as mounts)"
  "crates/kernel/verus/destroy_plan.rs|crates/kernel/src/destroy_plan.rs|        if row[i] != 0 {|        if row[i] != 0 \&\& i == 0 {|teardown audit passes a tenant still holding DMA grants"
  "crates/kernel/verus/destroy_plan.rs|crates/kernel/src/destroy_plan.rs|    while i < KINDS {|    while i + 1 < KINDS {|teardown audit never inspects the last kind"
  "crates/kernel/verus/pin_index.rs|crates/kernel/src/pin_index.rs|        self.forget(to);|        let _ = to;|rename over a pinned dir leaves its old pin naming the replacement"
  "crates/kernel/verus/pin_index.rs|crates/kernel/src/pin_index.rs|            self.s.name_remove(id);|            let _ = id;|unlink leaves a dangling id still naming the dead path"
  "crates/kernel/verus/pin_index.rs|crates/kernel/src/pin_index.rs|            self.s.name_insert(id, to);|            self.s.name_insert(id, from);|renamed directory's pin keeps resolving its old name"
  "crates/kernel/verus/pin_index.rs|crates/kernel/src/pin_index.rs|            return id;|            return fresh;|re-pinning a name mints an unbound id"
  "crates/kernel/verus/procview_step.rs|crates/kernel/src/procview_step.rs|    let free = if cur < total { total - cur } else { 0 };|    let free = if cur < limit { limit - cur } else { 0 };|meminfo MemFree above MemTotal (limit, not the visible total)"
  "crates/kernel/verus/procview_step.rs|crates/kernel/src/procview_step.rs|    let total = if host < limit { host } else { limit };|    let total = limit;|meminfo MemTotal past the host's frames"
  "crates/kernel/verus/procview_step.rs|crates/kernel/src/procview_step.rs|    us / 10_000 // 1_000_000 / USER_HZ|    us / 1_000 // 1_000_000 / USER_HZ|/proc/stat ticks not USER_HZ"
  "crates/kernel/verus/overlay_step.rs|crates/kernel/src/overlay_step.rs|Slot::Whiteout => Source::Hidden, // exec|Slot::Whiteout => Source::Base, // exec|unlinked path resurfaces from an older layer (whiteout ignored)"
  "crates/kernel/verus/overlay_step.rs|crates/kernel/src/overlay_step.rs|Slot::Present => Source::Overlay, // exec|Slot::Present => Source::Base, // exec|a write in the overlay is shadowed by the frozen layers"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|        return USER_MIN <= user_ptr \&\& user_ptr < USER_MAX;|        return USER_MIN <= user_ptr \&\& user_ptr <= USER_MAX;|empty user range accepts USER_MAX (kernel-adjacent address)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|cs \& 3 != 0|cs \& 1 != 0|usercopy fixup recovers a fault taken in user mode (CPL 2)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|        if page == last {|        if page >= first {|span validation accepts after checking only the first page"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|if entry \& user_bit != user_bit {|if entry \& user_bit == user_bit {|map leaves a user leaf under a supervisor-only upper table (U not promoted)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|flags.is_wx_violation()|false|map admits a writable+executable leaf (W^X)"
  "crates/hal/verus/pt_core.rs|crates/hal/src/pt_core.rs|    m.write(table, p1_index(vaddr), 0);|    m.write(table, p2_index(vaddr), 0);|unmap clears a cell off the walked leaf"
  "crates/kernel/verus/shm_zap_plan.rs|crates/kernel/src/shm_zap_plan.rs|    } else if ok {|    } else if true {|shm object changes after a failed (partial) unmap pass"
  "crates/kernel/verus/shm_zap_plan.rs|crates/kernel/src/shm_zap_plan.rs|} else { (ABORT, round) }|} else { (UNMAP, round) }|unmap runs after a failed prepare (ENOMEM is no longer all-or-nothing)"
  "crates/kernel/verus/shm_zap_plan.rs|crates/kernel/src/shm_zap_plan.rs|    } else if round + 1 < ZAP_ROUNDS {|    } else if true {|shm zap retries a re-shared unmap without bound"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|if file { (write \&\& writable, write|if file { (writable, write|read fault maps a shared file page writable unrecorded (lost write)"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|        (write \&\& writable, write \&\& writable)|        (write \&\& writable, false)|write fault not recorded dirty (lost write)"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|    !zapped \|\| !acked|    !zapped|unacked TLB shootdown treated as write-protected (lost write)"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|if p.wb == 2 { Pg { clean: true|if p.wb >= 1 { Pg { clean: true|writeback copies before the unmap pass (lost write)"
  "crates/kernel/verus/shm_wb_plan.rs|crates/kernel/src/shm_wb_plan.rs|    inflight == true|    false|snapshot copies only recorded pages while a writeback is in flight"
)

fail=0
check_root() {
  local r=$1
  # Only production modules by path; no item definitions in the root.
  if grep -vE '^\s*(//|#!\[|#\[path = "\.\./(\.\./[a-z_]+/)?src/[^"]+"\]$|pub mod [a-z_0-9]+;$|mod [a-z_0-9]+;$|extern crate alloc;$|fn main\(\) \{\}$|$)' "$r" | grep -q .; then
    echo "[verus] FAIL $r: roots may only include production files by #[path] (no copies)" >&2
    grep -nvE '^\s*(//|#!\[|#\[path = "\.\./(\.\./[a-z_]+/)?src/[^"]+"\]$|pub mod [a-z_0-9]+;$|mod [a-z_0-9]+;$|extern crate alloc;$|fn main\(\) \{\}$|$)' "$r" >&2
    return 1
  fi
}

# classify OUT: is a failing Verus run a genuine verification kill? Only if
# Verus reached verification ("N verified, M errors", M>0) AND reported no
# compile/resolution error (rustc error codes, unresolved names, type
# errors). Anything else is VACUOUS: the mutant never got checked.
classify() {
  if grep -Eq '^error(\[E[0-9]+\])?: (cannot find|unresolved|failed to resolve|mismatched types|expected|no (method|field|function)|use of undeclared)' <<<"$1" \
     || grep -Eq '^error\[E[0-9]+\]' <<<"$1"; then
    echo vacuous
  elif grep -Eq 'verification results:: [0-9]+ verified, [1-9][0-9]* errors' <<<"$1"; then
    echo killed
  else
    echo vacuous
  fi
}
# Must-fail self-test of the classifier (no Verus needed): a resolution error
# that still printed a results line is vacuous; a plain postcondition
# failure is a kill.
[[ $(classify $'error[E0412]: cannot find type `Vec` in this scope\nverification results:: 3 verified, 1 errors') == vacuous ]] \
  && [[ $(classify $'error: postcondition not satisfied\nverification results:: 7 verified, 1 errors\nerror: aborting due to 1 previous error') == killed ]] \
  && [[ $(classify $'error: aborting due to 1 previous error') == vacuous ]] \
  || { echo "[verus] FAIL classifier self-test" >&2; exit 1; }

shopt -s nullglob
roots=(crates/*/verus/*.rs)
declare -A selected=()
focused=0
if (( $# )); then
  [[ $1 == --roots && $# -ge 2 ]] || { echo 'usage: verify-verus.sh [--roots crates/.../verus/file.rs ...]' >&2; exit 2; }
  shift
  for r in "$@"; do
    [[ $r =~ ^crates/[a-z0-9_-]+/verus/[a-z0-9_]+\.rs$ && -f $r ]] || { echo "unknown Verus root: $r" >&2; exit 2; }
    selected[$r]=1
  done
  focused=1
  roots=("$@")
fi
declare -A rootok=()
[[ ${#roots[@]} -gt 0 ]] || { echo "[verus] no crate roots" >&2; exit 1; }
for r in "${roots[@]}"; do
  check_root "$r" || { fail=1; continue; }
  t0=$(date +%s)
  if out=$("$VERUS" --triggers-mode silent "$r" 2>&1); then
    if grep -Eq 'verification results:: [1-9][0-9]* verified, 0 errors' <<<"$out"; then
      rootok[$r]=1
      echo "[verus] PASS $r ($(grep -o 'verification results:: .*' <<<"$out")) $(( $(date +%s) - t0 ))s"
    else
      echo "$out" | tail -20
      echo "[verus] FAIL $r: exited 0 but did not verify anything" >&2; fail=1
    fi
  else
    echo "$out" | tail -40
    echo "[verus] FAIL $r" >&2; fail=1
  fi
done

# Mutants run on a scratch copy of the tree (same relative layout).
# End-to-end must-fail control: a real Verus run on a root whose production
# file gained a resolution error (f2f9305-style missing import) must be
# classified VACUOUS, never as a kill.
vr=crates/kernel/verus/snapshot_reader.rs
if (( focused )); then vr=${roots[0]}; fi
if [[ -n ${rootok[$vr]:-} ]]; then
  crate=${vr%/verus/*}; tmp=$(mktemp -d); mkdir -p "$tmp/$crate"
  cp -r "$crate/src" "$crate/verus" "$tmp/$crate/"
  # Roots may #[path]-include a sibling crate's production src (e.g. hal sync).
  for sib in crates/*/src; do [[ -e "$tmp/$sib" ]] || { mkdir -p "$tmp/${sib%/src}"; cp -r "$sib" "$tmp/${sib%/src}/"; }; done
  printf '\nfn __rk_vacuous_control() -> RkUndefinedType { 0 }\n' >> "$tmp/$vr"
  vout=$("$VERUS" --triggers-mode silent "$tmp/$vr" 2>&1) && vc=survived || vc=$(classify "$vout")
  if [[ $vc == vacuous ]]; then echo "[verus] vacuous-control OK (compile error not counted as a kill)"
  else echo "[verus] FAIL vacuous-control classified '$vc'" >&2; grep -m5 -E '^error' <<<"$vout" >&2; fail=1; fi
  rm -rf "$tmp"
else
  echo "[verus] FAIL vacuous-control needs $vr to verify" >&2; fail=1
fi
for m in "${MUTANTS[@]}"; do
  # '\|' in a pattern is a literal '|' (the field separator is '|').
  IFS='|' read -r r f old new what <<<"${m//\\|/$'\x01'}"
  if (( focused )) && [[ -z ${selected[$r]:-} ]]; then continue; fi
  old=${old//$'\x01'/|}; new=${new//$'\x01'/|}
  if [[ -z ${rootok[$r]:-} ]]; then
    echo "[verus] FAIL mutant '$what': root $r did not verify unmutated, kill would be vacuous" >&2; fail=1; continue
  fi
  tmp=$(mktemp -d)
  # Copy the whole crate (src + verus) so roots that #[path]-include several
  # files still compile; a compile error must not count as a kill.
  crate=$(echo "$r" | cut -d/ -f1-2)
  mkdir -p "$tmp/$crate"
  cp -r "$crate/src" "$crate/verus" "$tmp/$crate/"
  # Roots may #[path]-include a sibling crate's production src (e.g. hal sync).
  for sib in crates/*/src; do [[ -e "$tmp/$sib" ]] || { mkdir -p "$tmp/${sib%/src}"; cp -r "$sib" "$tmp/${sib%/src}/"; }; done
  if ! OLD="$old" NEW="$new" python3 - "$tmp/$f" <<'EOF'
import os, sys
p = sys.argv[1]; s = open(p).read(); o = os.environ["OLD"].replace("\\&", "&"); n = os.environ["NEW"].replace("\\&", "&")
if s.count(o) != 1:
    sys.exit(1)
open(p, "w").write(s.replace(o, n))
EOF
  then
    echo "[verus] FAIL mutant '$what': pattern not found exactly once in $f (update MUTANTS)" >&2; fail=1
  elif mout=$("$VERUS" --triggers-mode silent "$tmp/$r" 2>&1); then
    echo "[verus] FAIL mutant survived: $what ($f)" >&2; fail=1
  elif [[ $(classify "$mout") == killed ]]; then
    echo "[verus] killed mutant: $what"
  else
    echo "[verus] FAIL mutant '$what' VACUOUS: compile/resolution error, not a verification failure:" >&2
    grep -m5 -E '^error' <<<"$mout" >&2; fail=1
  fi
  rm -rf "$tmp"
done
if (( focused )); then
  [[ $fail == 0 ]] || exit 1
  echo '[verus] selected roots and their mutants passed (not the full gate)'
  exit 0
fi
# Structural every-path lint for pid-taking syscalls (calf, P1.3); its own
# mutants must all be killed.
# Statements composed by FormLang/RustIsolation.lean (tenant noninterference)
# must not change without re-checking the Lean theorem.
python3 scripts/verus_facts_lean.py --check || { echo "[verus] FAIL isolation-facts drift" >&2; fail=1; }
python3 scripts/verify-pid-reach.py --mutants || { echo "[verus] FAIL verify-pid-reach.py" >&2; fail=1; }
python3 scripts/verify-frame-release-sites.py --mutants || { echo "[verus] FAIL verify-frame-release-sites.py" >&2; fail=1; }
python3 scripts/verify-fork-tree-steps.py --mutants || { echo "[verus] FAIL verify-fork-tree-steps.py" >&2; fail=1; }
python3 scripts/verify-frame-alloc-sites.py --mutants || { echo "[verus] FAIL verify-frame-alloc-sites.py" >&2; fail=1; }
python3 scripts/verify-dma-sites.py --mutants || { echo "[verus] FAIL verify-dma-sites.py" >&2; fail=1; }
python3 scripts/verify-shootdown-sites.py --mutants || { echo "[verus] FAIL verify-shootdown-sites.py" >&2; fail=1; }
python3 scripts/verify-secret-flow.py --mutants || { echo "[verus] FAIL verify-secret-flow.py" >&2; fail=1; }
[[ $fail == 0 ]] && echo "[verus] OK" || { echo "[verus] FAILED" >&2; exit 1; }
