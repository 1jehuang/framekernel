#!/usr/bin/env python3
"""Snapshot randomness call-site completeness: no forked/thawed/restored task
can reach Ring 3 with a randomness source it shares with another task, except
the user-memory bytes Linux itself shares on fork (documented below).

Legacy noncryptographic generator arithmetic is proved in Verus (crates/kernel/verus/rng_core.rs:
reseed_mix injective in fresh entropy) and Kani
(rng::reseed_proofs::prove_every_generator_reseeded_after_copy: four steps
on three generators check the legacy fresh-word counter). A separate Kani
harness checks loss of each seed draw revokes an arbitrary prior output key
and budget. Neither HMAC security nor CPU entropy quality is proved.
verify-clone-resync.py pins the reseed in
spawn_child_context_with/execve/capture. This lint closes the remaining
call-site gaps:

1. ProcessContext holds its generator only via the single struct literal in
   `with_inet_ns` (`rng: SandboxRng::from_hardware()`), so every process,
   including fork children, thaw clones (capture) and restored images, starts
   from fresh hardware entropy. No production `.rng =` write, `mem::swap`,
   `mem::replace` or `mem::take` can move a generator between processes.
2. Userspace-visible kernel randomness is only getrandom(2): SYS_GETRANDOM
   dispatches to sys_getrandom, which draws from `self.rng` (per process).
3. Raw hardware entropy is consumed in the kernel only at vetted sites:
   AT_RANDOM (elf.rs, per exec), the image seal key (kernel-only secret) and
   the snapshot principal (lib.rs). Anything new must be reviewed here.
4. AT_RANDOM (libc stack canary + pointer guard) is written exactly once,
   from `at_random_bytes(hal::rng::try_hardware_entropy_u64)` in the ELF loader,
   so every execve gets fresh canaries. fork/thaw clones inherit the user
   stack bytes exactly like Linux fork (changing a live canary would crash
   the process); they diverge on the next execve and every getrandom.
5. vDSO: the image exports no getrandom/vgetrandom entry, so libc keeps no
   vDSO-backed RNG state (Linux 6.11 vgetrandom) that a thaw could replay;
   libc falls back to the reseeded getrandom syscall. The vDSO/vvar range is
   excluded from snapshot image pages (image_io in_vdso).

`--selftest` mutates the sources and requires each mutant to be caught.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SRC = ROOT / "crates/kernel/src"
VDSO = ROOT / "crates/kernel/vdso"

ENTROPY_SITES = {
    "elf.rs": ["let rand_bytes = at_random_bytes(hal::rng::try_hardware_entropy_u64)"],
    "linux_abi/tasks/live_snapshot/image_io.rs": [
        "None => SealKey::try_from_entropy(hal::rng::try_hardware_entropy_u64).ok_or(-EAGAIN)?,"
    ],
    "lib.rs": ["if hal::rng::try_hardware_entropy_u64().is_none() {",
               "let Some(word) = hal::rng::try_hardware_entropy_u64() else {"],
}
RNG_FILES = {"rng.rs", "rng_core.rs", "fuzz_tests.rs"}


def fn_body(src, name):
    m = re.search(r"\bfn\s+" + re.escape(name) + r"\b[^{]*\{", src)
    if not m:
        return ""
    i, d = m.end(), 1
    while d and i < len(src):
        d += {"{": 1, "}": -1}.get(src[i], 0)
        i += 1
    return src[m.start():i]


def strip_tests(t):
    """Drop every `#[cfg(test)]` / `#[cfg(kani)]` module body (brace-matched)."""
    out, i = [], 0
    for m in re.finditer(r"#\[cfg\((test|kani)\)\]\s*(pub(\([^)]*\))?\s+)?mod\s+\w+\s*\{", t):
        if m.start() < i:
            continue
        out.append(t[i:m.start()])
        j, d = m.end(), 1
        while d and j < len(t):
            d += {"{": 1, "}": -1}.get(t[j], 0)
            j += 1
        i = j
    out.append(t[i:])
    return "".join(out)


def code_lines(t):
    for line in strip_tests(t).splitlines():
        s = line.strip()
        if s and not s.startswith("//"):
            yield s


def check(files, vdso):
    errs = []
    la = files.get("linux_abi.rs", "")
    # 1. single generator binding, fresh entropy.
    binds = [(r, s) for r, t in files.items() if r.startswith("linux_abi")
             for s in code_lines(t) if re.match(r"rng\s*:", s)]
    if binds != [("linux_abi.rs", "rng: SandboxRng::from_hardware(),")]:
        errs.append(f"ProcessContext generator binding not exactly from_hardware once: {binds}")
    if "rng: SandboxRng::from_hardware()," not in fn_body(la, "with_inet_ns"):
        errs.append("with_inet_ns does not seed the process generator from hardware")
    for r, t in files.items():
        if r in RNG_FILES:
            continue
        for s in code_lines(t):
            if re.search(r"\.rng\s*=[^=]", s) or re.search(r"mem::(swap|replace|take)\([^)]*\brng\b", s):
                errs.append(f"{r}: generator moved/overwritten: {s}")
            if r.startswith("linux_abi") and re.search(r"\.(freeze|fork|thaw)\(\)|FrozenRng", s) \
                    and "rng" in s.lower():
                errs.append(f"{r}: unvetted generator copy: {s}")
    # 2. getrandom draws from the per-process generator.
    gr = fn_body(la, "sys_getrandom")
    expected_getrandom = """fn sys_getrandom(&mut self, buf_ptr: u64, count: u64) -> i64 {
        let len = (count as usize).min(256);
        let mut storage = crate::rng::SecretBytes([0u8; 256]);
        let kbuf = &mut storage.0[..len];
        if self.rng.fill_bytes(kbuf).is_none() {
            return -EAGAIN;
        }
        self.copy_out(buf_ptr, kbuf)
            .map(|()| len as i64)
            .unwrap_or_else(|e| e)
    }"""
    if gr.split() != expected_getrandom.split():
        errs.append('getrandom must use wiped storage and copy only after successful generation')
    rng = files.get('rng.rs', '')
    # A ghost counter alone would still pass if a source word were replaced
    # with zero, or if the mix were removed but credit were still awarded.
    draws = ' '.join(['hal::rng::hardware_entropy_u64(),'] * 4)
    legacy = {
        'from_hardware': f'state: [ {draws} ], fork_epoch: 0, #[cfg(any(test, kani))] fresh_words: 4,',
        'reseed_on_fork': f'let e = [ {draws} ]; '
            'rng_core::reseed_mix(&mut self.state, e, self.fork_epoch); '
            '#[cfg(any(test, kani))] { self.fresh_words = self.fresh_words.saturating_add(4); }',
        'fork': 'fresh_words: 0, }; c.reseed_on_fork(); c }',
        'thaw': 'fresh_words: 0, }; r.reseed_on_fork(); r }',
    }
    for method, fragment in legacy.items():
        if fragment not in ' '.join(fn_body(rng, method).split()):
            errs.append(f'{method}: review legacy draw provenance')
    drbg = files.get('sandbox_drbg.rs', '')
    for source, declaration, fields in [
        (rng, 'impl<const N: usize> Drop for SecretBytes<N>', ['0']),
        (drbg, 'impl Drop for Drbg', ['key', 'value']),
    ]:
        wipe = ' '.join(f'hal::rng::wipe_bytes(&mut self.{field});' for field in fields)
        expected = declaration + ' { fn drop(&mut self) { ' + wipe + ' } }'
        if expected not in ' '.join(strip_tests(source).split()):
            errs.append('missing erasure: ' + declaration)
    # Match the complete reset, not just ordered fragments: extra draws,
    # reversed chunks and mutations between filling and publication matter.
    reset = """fn reset_output(&mut self, mut draw: impl FnMut() -> Option<u64>) -> Option<()> {
        self.output = None;
        self.remaining = 0;
        let mut seed = SecretBytes([0u8; 48]);
        for word in seed.0.chunks_exact_mut(8) {
            word.copy_from_slice(&drbg_seed::encode(draw())?);
        }
        self.output = Some(Drbg::new(&seed.0));
        self.remaining = 1 << 20;
        Some(())
    }"""
    if fn_body(rng, 'reset_output').split() != reset.split():
        errs.append('reset_output: expected ordered fail-closed six-word seed assembly')
    for method, steps in {
        'from_hardware': ['rng.reset_output(hal::rng::try_hardware_entropy_u64)'],
        'reseed_on_fork': ['self.reset_output(hal::rng::try_hardware_entropy_u64)'],
        'fill_bytes': ['self.fill_with(buf, hal::rng::try_hardware_entropy_u64)'],
        'fill_with': ['let (reseed, next) = drbg_budget::plan(self.remaining, buf.len())?;', 'if reseed {', 'self.reset_output(draw)?;',
                      'self.output.as_mut()?.generate(buf);', 'self.remaining = next;'],
    }.items():
        body = fn_body(rng, method)
        for step in steps:
            if step not in body:
                errs.append(f'{method}: missing or reordered {step}')
                break
            body = body.split(step, 1)[1]
    if "Ok(()) => self.sys_getrandom(args.a1, args.a2)," not in la:
        errs.append("SYS_GETRANDOM does not dispatch to sys_getrandom")
    # 3. raw entropy consumers are vetted.
    for r, t in files.items():
        if r in RNG_FILES:
            continue
        for s in code_lines(t):
            if "hardware_entropy" in s and s not in ENTROPY_SITES.get(r, []):
                errs.append(f"{r}: unvetted hardware entropy consumer: {s}")
    for r, lines in ENTROPY_SITES.items():
        for s in lines:
            if s not in files.get(r, ""):
                errs.append(f"{r}: missing pinned entropy site: {s}")
    # 4. AT_RANDOM: one write, from the fresh bytes, in the loader.
    elf = strip_tests(files.get("elf.rs", ""))
    w = elf.count("copy_to_user(rand_addr,")
    if w != 1 or "hal::uaccess::copy_to_user(rand_addr, &rand_bytes)" not in elf:
        errs.append(f"AT_RANDOM not written exactly once from fresh bytes ({w} writes)")
    if "AT_RANDOM" not in elf or not re.search(r"fn at_random_bytes\b", elf):
        errs.append("AT_RANDOM auxv entry / at_random_bytes missing")
    # 5. vDSO exports no RNG state.
    for name, data in vdso.items():
        if re.search(rb"getrandom", data, re.I):
            errs.append(f"vDSO {name} exports getrandom: needs a thaw generation counter")
    if "fn in_vdso(" not in files.get("linux_abi/tasks/live_snapshot/image_io.rs", ""):
        errs.append("snapshot image no longer excludes the vDSO/vvar pages")
    return errs


def load():
    files = {str(p.relative_to(SRC)): p.read_text() for p in SRC.rglob("*.rs")}
    vdso = {p.name: p.read_bytes() for p in (VDSO / "vdso.so", VDSO / "vdso.S", VDSO / "vdso.lds")}
    return files, vdso


MUTANTS = [
    ('rng.rs', 'state: [\n                hal::rng::hardware_entropy_u64(),', 'state: [0,'),
    ('rng.rs', 'let e = [\n            hal::rng::hardware_entropy_u64(),', 'let e = [0,'),
    ('rng.rs', 'rng_core::reseed_mix(&mut self.state, e, self.fork_epoch);', ''),
    ('rng.rs', 'c.reseed_on_fork();', ''),
    ('rng.rs', 'r.reseed_on_fork();', ''),
    ('rng.rs', 'hal::rng::wipe_bytes(&mut self.0);', ''),
    ('sandbox_drbg.rs', 'hal::rng::wipe_bytes(&mut self.key);', ''),
    ('sandbox_drbg.rs', 'hal::rng::wipe_bytes(&mut self.value);', ''),
    ('linux_abi.rs', 'crate::rng::SecretBytes([0u8; 256])', '[0u8; 256]'),
    ('rng.rs', 'drbg_budget::plan(self.remaining, buf.len())?', '(false, 1)'),
    ('linux_abi/tasks/live_snapshot/image_io.rs', 'hal::rng::try_hardware_entropy_u64', '|| Some(0)'),
    ('lib.rs', 'let Some(word) = hal::rng::try_hardware_entropy_u64()', 'let Some(word) = Some(hal::rng::hardware_entropy_u64())'),
    ("linux_abi.rs", "rng: SandboxRng::from_hardware(),", "rng: crate::rng::FrozenRng::zero().thaw(),"),
    ('linux_abi.rs', 'if self.rng.fill_bytes(kbuf).is_none()', 'if false'),
    ('linux_abi.rs', 'if self.rng.fill_bytes(kbuf).is_none()', 'let _ = self.copy_out(buf_ptr, kbuf); if self.rng.fill_bytes(kbuf).is_none()'),
    ('rng.rs', 'self.output = None;', ''),
    ('rng.rs', 'drbg_seed::encode(draw())?', 'drbg_seed::encode(draw()).unwrap_or([0; 8])'),
    ('rng.rs', 'seed.0.chunks_exact_mut(8)', 'seed.0.chunks_exact_mut(8).rev()'),
    ('rng.rs', 'word.copy_from_slice(', 'let _ = draw(); word.copy_from_slice('),
    ('rng.rs', 'self.reset_output(hal::rng::try_hardware_entropy_u64)', 'Some(())'),
    ('rng.rs', 'self.output.as_mut()?.generate(buf);', 'buf.fill(0);'),
    ('rng.rs', 'self.remaining = next;', ''),
    ("linux_abi.rs", "Ok(()) => self.sys_getrandom(args.a1, args.a2),", "Ok(()) => 0,"),
    ("elf.rs", "let rand_bytes = at_random_bytes(hal::rng::try_hardware_entropy_u64)",
     "let rand_bytes = at_random_bytes(|| Some(0x1234))"),
    ("elf.rs", "    hal::uaccess::copy_to_user(rand_addr, &rand_bytes)",
     "    hal::uaccess::copy_to_user(rand_addr, &[0u8; 16])"),
    ("linux_abi/tasks.rs", "    child.rng.reseed_on_fork();\n",
     "    child.rng = parent.rng.fork();\n"),
    ("linux_abi/tasks.rs", "    child.rng.reseed_on_fork();\n",
     "    core::mem::swap(&mut child.rng, &mut SandboxRng::from_hardware());\n"),
    ("lib.rs", "let Some(word) = hal::rng::try_hardware_entropy_u64() else {",
     "let Some(word) = hal::rng::try_hardware_entropy_u64() else { let x = hal::rng::hardware_entropy_u64();"),
    ("linux_abi/tasks/live_snapshot/image_io.rs", "fn in_vdso(", "fn in_vdso_unused("),
    ("@vdso.S", ".globl\t__vdso_time", ".globl\t__vdso_getrandom\n\t.globl\t__vdso_time"),
]


def main():
    files, vdso = load()
    errs = check(files, vdso)
    if errs:
        print("verify-snapshot-randomness: FAIL")
        for e in errs:
            print("  " + e)
        sys.exit(1)
    if "--selftest" in sys.argv:
        for i, (rel, old, new) in enumerate(MUTANTS):
            f, v = dict(files), dict(vdso)
            if rel.startswith("@"):
                n = rel[1:]
                assert v[n].count(old.encode()) == 1, (rel, old)
                v[n] = v[n].replace(old.encode(), new.encode())
            else:
                assert f[rel].count(old) == 1, (rel, old)
                f[rel] = f[rel].replace(old, new)
            if not check(f, v):
                print(f"verify-snapshot-randomness: mutant {i} SURVIVED")
                sys.exit(1)
        print(f"verify-snapshot-randomness: {len(MUTANTS)} mutants killed")
    print("verify-snapshot-randomness: ok (every process generator is fresh+reseeded; "
          "AT_RANDOM per exec; no vDSO RNG state)")


main()
