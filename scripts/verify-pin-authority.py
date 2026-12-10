#!/usr/bin/env python3
"""VFS inode-level concurrent authority: a rename/unlink racing a pinned
(dirfd / O_PATH / RESOLVE_IN_ROOT / bind source) resolve cannot hand out a
node outside the pinned root.

The argument has three parts; Verus proves the first, this lint pins the
other two in source so they cannot silently regress:

1. Verus (crates/kernel/src/pin_index.rs): the pin maps are mutually
   inverse, `forget` leaves no id naming the path, `rename` moves exactly
   the renamed directory's id and drops any id of the overwritten name, and
   `lemma_name_follows_inode`: a pin's name only changes by a rename of
   exactly that name.
2. ENCAPSULATION: the std maps behind the index (`PinMaps.ids/.names`) are
   edited only by the trusted `PinStore` glue, every VFS edit goes through
   `Pins::{pin, forget, rename}`, and the rename and unlink paths call them.
3. ATOMICITY: every reader of a pin's current name (`pin_base`, the bind and
   mount-attr paths) reads it from a `&VfsState` obtained from ONE
   `self.inner.lock()` that is held through the walk that consumes it (no
   second lock, no drop of the guard), with the mount lock taken first. All
   rename/unlink edits need `&mut VfsState`, i.e. the same lock, so a
   racing rename/unlink linearizes wholly before or after the resolve.

`--selftest` mutates scratch copies and requires every mutant caught.
"""
import pathlib
import re
import shutil
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = "crates/kernel/src"
VFS = f"{SRC}/vfs.rs"
ROOTED = f"{SRC}/vfs_rooted.rs"
BIND = f"{SRC}/vfs_bind.rs"
PIN = f"{SRC}/pin_index.rs"

# Functions that read a pin's current name and consume it under the lock.
READERS = {
    ROOTED: ["open_from_directory", "proc_child_visible", "directory_display",
             "open_at_directory", "mutate_at_directory"],
    BIND: ["set_mount_attrs", "bind_paths"],
}


def strip_tests(s):
    i = s.find("#[cfg(test)]\nmod tests")
    return s if i < 0 else s[:i]


def block(src, head):
    m = re.search(head, src)
    if not m:
        return None
    i = src.index("{", m.end())
    d = 0
    for j in range(i, len(src)):
        d += {"{": 1, "}": -1}.get(src[j], 0)
        if d == 0:
            return src[m.start():j + 1]
    return None


def check(root):
    errs = []
    rd = lambda f: (root / f).read_text()
    pin = rd(PIN)
    for anchor in ["self.forget(to);", "self.s.name_remove(id);",
                   "pub(crate) proof fn lemma_name_follows_inode",
                   "pub(crate) closed spec fn wf(self) -> bool { inv(self.s) }"]:
        if anchor not in pin:
            errs.append(f"verus: pin_index lost `{anchor}`")
    # 2. encapsulation
    vfs = strip_tests(rd(VFS))
    glue = block(vfs, r"impl pin_index::PinStore for PinMaps")
    if glue is None:
        errs.append("encap: PinStore glue impl missing")
        glue = ""
    # PinMaps' fields are private to `vfs` and its #[path] children.
    for f in sorted((root / SRC).glob("vfs*.rs")):
        rel = str(f.relative_to(root))
        s = strip_tests(f.read_text())
        if rel == VFS:
            s = s.replace(glue, "")
        for m in re.finditer(r"\.(ids|names)\s*\.\s*(insert|remove|clear|retain|entry|get_mut|append|extend)\b", s):
            errs.append(f"encap: {rel}: raw pin map edit `.{m.group(1)}.{m.group(2)}` outside PinStore glue")
        if re.search(r"\b(dir_id|dir_name)\b", s):
            errs.append(f"encap: {rel}: legacy unproved pin map dir_id/dir_name")
    if "pins: pin_index::Pins<PinMaps>," not in vfs:
        errs.append("encap: InoTable pins is not the verified Pins type")
    if "t.pins.forget(" not in (block(vfs, r"fn forget_ino\(") or ""):
        errs.append("encap: unlink/rmdir path no longer forgets the pin")
    rn = block(vfs, r"for \(ino, from, to\) in renumber") or ""
    if "t.pins.rename(&from, &to)" not in rn:
        errs.append("encap: rename does not move pins through Pins::rename")
    # 3. atomicity
    for f, fns in READERS.items():
        s = strip_tests(rd(f))
        for fn in fns:
            b = block(s, rf"fn {fn}\(")
            if b is None:
                errs.append(f"atomic: {f}: reader {fn} missing")
                continue
            n = b.count("inner.lock()")
            if n != 1:
                errs.append(f"atomic: {f}: {fn} takes the VFS lock {n} times (must be exactly once)")
            if re.search(r"\bdrop\(\s*st\s*\)|MutexGuard::unlocked|force_unlock", b):
                errs.append(f"atomic: {f}: {fn} releases the VFS lock mid-resolve")
            ml = b.find("m.lock()")
            ml = ml if ml >= 0 else b.find("mounts.lock()")
            if ml >= 0 and ml > b.find("inner.lock()"):
                errs.append(f"atomic: {f}: {fn} takes the mount lock after the VFS lock")
    # every non-test reader of a pin name goes through &VfsState / self.inos
    for f in (ROOTED, BIND):
        s = strip_tests(rd(f))
        pb = block(s, r"fn pin_base\(")
        if f == ROOTED and (pb is None or "st: &VfsState" not in pb):
            errs.append("atomic: pin_base no longer reads from a locked &VfsState")
        for m in re.finditer(r"\bfn (\w+)\([^)]*\)", s):
            b = block(s[m.start():], r"fn \w+\(") or ""
            reads = "pins.store().name(" in b or "pin_base(" in b
            if reads and m.group(1) not in READERS.get(f, []) + ["pin_base", "resolve_mount"]:
                errs.append(f"atomic: {f}: new pin-name reader {m.group(1)} not audited")
    return errs


MUTANTS = [
    (PIN, "        self.forget(to);\n", "", "rename keeps the overwritten name's pin"),
    (VFS, "            if from != to {\n                t.pins.rename(&from, &to);\n            }",
     "            if let Some(id) = t.pins.store().ids.get(&from).copied() {\n                t.pins.store().clone().ids.insert(to.clone(), id);\n            }",
     "rename edits pin maps directly"),
    (VFS, "            t.pins.forget(&path.to_string());", "", "unlink leaves the pin naming the dead path"),
    (ROOTED, "        let mut st = self.inner.lock();\n        let root = self.pin_base(&st, mounts.as_deref(), pin)?;\n",
     "        let root = self.pin_base(&self.inner.lock(), mounts.as_deref(), pin)?;\n        let mut st = self.inner.lock();\n",
     "resolve re-locks between reading the pin name and walking"),
    (ROOTED, "        let mut st = self.inner.lock();\n        let base = self.pin_base(&st, mounts.as_deref(), pin)?;\n",
     "        let mut st = self.inner.lock();\n        let base = self.pin_base(&st, mounts.as_deref(), pin)?;\n        drop(st);\n        let mut st = self.inner.lock();\n",
     "openat drops the guard mid-resolve"),
    (BIND, "    pub(super) fn directory_id(", "    pub(crate) fn sneaky(&self, pin: &DirectoryPin) -> Option<String> {\n        self.inner.lock().inos.pins.store().name(pin.id).cloned()\n    }\n    pub(super) fn directory_id(",
     "unaudited pin-name reader"),
]


def selftest():
    if check(ROOT):
        print("selftest: tree not clean", file=sys.stderr)
        return False
    ok = True
    with tempfile.TemporaryDirectory() as td:
        base = pathlib.Path(td)
        shutil.copytree(ROOT / SRC, base / SRC)
        for f, old, new, what in MUTANTS:
            p = base / f
            src = p.read_text()
            if src.count(old) != 1:
                print(f"MUTANT {what}: pattern not unique in {f} ({src.count(old)})")
                ok = False
                continue
            p.write_text(src.replace(old, new))
            caught = check(base)
            p.write_text(src)
            print(f"{'caught' if caught else 'MISSED'}: {what}" + (f" -> {caught[0]}" if caught else ""))
            ok &= bool(caught)
    return ok


def main():
    errs = check(ROOT)
    for e in errs:
        print("FAIL", e)
    if not errs:
        print(f"verify-pin-authority: {sum(map(len, READERS.values()))} pin-name readers atomic, "
              "pin maps encapsulated: OK")
    rc = 1 if errs else 0
    if "--selftest" in sys.argv:
        if selftest():
            print(f"selftest: {len(MUTANTS)}/{len(MUTANTS)} mutants caught")
        else:
            rc = 1
    sys.exit(rc)


if __name__ == "__main__":
    main()
