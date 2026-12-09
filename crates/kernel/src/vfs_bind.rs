//! Resolve both operands and publish the bind as one mount-table/VFS transaction.
use super::*;

impl CowVfs {
    pub(crate) fn bind_paths(
        &self,
        cwd: &str,
        src: (&str, Option<&DirectoryPin>),
        dst: (&str, Option<&DirectoryPin>),
        rec: bool,
    ) -> Result<(), i64> {
        let mut table = self.mounts.as_ref().ok_or(-1i64)?.lock();
        let st = self.inner.lock();
        let resolve = |(raw, pin): (&str, Option<&DirectoryPin>)| -> Result<(String, bool), i64> {
            let name = if let Some(pin) = pin {
                // The synthetic fd entry must be reachable through this proc view.
                let proc = table.resolve("/proc")?;
                if proc.backing != "/proc" || !st.is_dir("/", "/proc") {
                    return Err(-2);
                }
                for (end, _) in raw
                    .match_indices('/')
                    .skip(2)
                    .chain(core::iter::once((raw.len(), "")))
                {
                    let part = &raw[..end];
                    let r = table.resolve(part)?;
                    if r.mount != proc.mount || r.backing != part || st.lookup_entry(part).is_some()
                    {
                        return Err(-2);
                    }
                }
                self.pin_base(&st, Some(&table), pin)
                    .map_err(|e| e.to_errno())?
            } else {
                Self::walk_locked(&st, Some(&table), cwd, raw, true).map_err(|e| e.to_errno())?
            };
            let backing = table.resolve(&name)?.backing;
            match st.kind(&backing) {
                Kind::Absent => Err(-2),
                kind => Ok((name, kind == Kind::Dir)),
            }
        };
        let (source, source_dir) = resolve(src)?;
        let (target, target_dir) = resolve(dst)?;
        if source_dir != target_dir {
            return Err(-20);
        }
        table.bind(&source, &target, rec)
    }
}
