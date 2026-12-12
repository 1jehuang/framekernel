#!/usr/bin/env python3
"""Structural every-path check: control-plane secrets never reach a tenant
(AGENTS.md invariant 4, "Secrets out of tenants").

The only control-plane secret the kernel holds is the snapshot sealing host
key (UEFI `RkSnapKey`, boot-services-only). Its whole flow is pinned here:

  loader   boot-uefi `load_host_key` -> `hal::boot::host_key::set`, followed
           by a volatile wipe of the firmware-facing buffer.
  slot     `hal::boot::host_key` (Kani `prove_host_key_taken_once_and_wiped`,
           Verus `next_state`): handed out at most once, slot wiped.
  type     `snapshot_seal::SealKey` is the compile-time no-export marker:
           private field, no Clone/Copy/Debug/Display/Deref/AsRef/Borrow/Into
           (the `NO_EXPORT` const fails the build if one appears; compile_fail
           doctests pin field privacy), `Drop` wipes. Only `seal_owned`, `open`
           and `SealKey::tenant` read the bytes, straight into HMAC.
  derive   `image_io::seal_key` is the only `host_key::take` caller; the raw
           host key only feeds `SealKey::from_host` (HMAC, then wiped). The
           root lives only in the private `SEAL` static, read only by
           `seal_key` (private fn).
  use      every `seal_key(principal)` result is bound as `(seal_k, tenant)` and `seal_k` is
           used only as the first argument of `snapshot_seal::seal_owned/open`
           and then dropped (wiped). Neither returns key bytes: `seal` emits
           body || tenant || HMAC tag, `open` a sub-slice of its input, and in
           `snapshot_seal.rs` `key` only reaches the HMAC constructor.

So no syscall, VFS write, user copy or log line can be handed the key; the
only key-dependent bytes a tenant sees are HMAC-SHA256 tags (PRF assumption).

`--mutants` re-runs the check on in-memory mutations (each must FAIL).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMAGE_IO = "crates/kernel/src/linux_abi/tasks/live_snapshot/image_io.rs"
SEAL_RS = "crates/kernel/src/snapshot_seal.rs"
UEFI = "crates/boot-uefi/src/uefi.rs"


def fn_body(src, name):
    """(signature line, body text) of the first `fn name`."""
    m = re.search(r"^([^\n]*\bfn " + re.escape(name) + r"\b[^\n]*)", src, re.M)
    if not m:
        return None, None
    i = src.index("{", m.end(1) - 1 if src[m.end(1) - 1] == "{" else m.end(1))
    depth = 0
    for j in range(i, len(src)):
        if src[j] == "{":
            depth += 1
        elif src[j] == "}":
            depth -= 1
            if depth == 0:
                return m.group(1), src[i : j + 1]
    return m.group(1), src[i:]


def strip_comments(s):
    s = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', s)
    return re.sub(r"//[^\n]*", "", s)


def rs_files():
    for p in sorted((ROOT / "crates").rglob("*.rs")):
        rel = str(p.relative_to(ROOT))
        if "/verus/" in rel or "/target/" in rel:
            continue
        yield rel


def check(files):
    errs = []
    src = {k: strip_comments(v) for k, v in files.items()}
    _, dispatch = fn_body(src['crates/kernel/src/linux_abi.rs'], 'snapshot_ioctl')
    predispatch = (dispatch or '').split('Some(match args.a2', 1)[0]
    if not re.search(r'if matches!\(args\.a2, RK_SNAP_EXPORT \| RK_SNAP_IMPORT\)\s*'
                     r'&& p\.snapshot_principal\.is_none\(\)\s*\{\s*return Some\(SyscallAction::Return\(-1\)\);', predispatch):
        errs.append('snapshot ioctl: unassigned caller not denied before portable dispatch')
    _, wipe = fn_body(src['crates/hal/src/rng.rs'], 'wipe_bytes')
    if re.sub(r"\s+", "", wipe or "") != (
        "{forbyteinbytes{unsafe{core::ptr::write_volatile(byte,0)};}"
        "core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);}"
    ):
        errs.append("HAL: expected a volatile zero per byte followed by a compiler fence")
    _, loader = fn_body(src[UEFI], "load_host_key")
    if not loader or not re.search(
        r"for b in buf\.iter_mut\(\) \{\s*unsafe \{ core::ptr::write_volatile\(b, 0\) \};\s*\}\s*out\s*\}\Z",
        loader,
    ):
        errs.append("loader: expected volatile firmware-buffer wipe before returning result")
    # Loader is the only `set`; seal_key the only `take` / `tenant_key` user.
    for rel, s in src.items():
        if "host_key::set(" in s and rel != UEFI:
            errs.append(f"{rel}: host_key::set outside the loader")
        if "host_key::take(" in s and rel != IMAGE_IO:
            errs.append(f"{rel}: host_key::take outside image_io::seal_key")
        if re.search(r"SealKey::(?:try_)?from_(host|entropy)\(|\.tenant\(principal", s) and rel not in (IMAGE_IO, SEAL_RS):
            errs.append(f"{rel}: SealKey minted outside seal_key")
        if rel != IMAGE_IO and re.search(r"\bseal_key\b", s):
            errs.append(f"{rel}: seal_key referenced outside image_io")
    io = src[IMAGE_IO]
    sig, body = fn_body(io, "seal_key")
    if body is None:
        return errs + ["image_io: seal_key not found"]
    if re.match(r"\s*pub", sig):
        errs.append("image_io: seal_key must stay private")
    rest = io.replace(body, "")
    if io.count("host_key::take(") != body.count("host_key::take("):
        errs.append("image_io: host_key::take outside seal_key")
    for mint in ("SealKey::from_host(", "SealKey::from_entropy(", "SealKey::try_from_entropy(", ".tenant("):
        if io.count(mint) != body.count(mint):
            errs.append(f"image_io: {mint} outside seal_key")
    seal_uses = [m.start() for m in re.finditer(r"\bSEAL\b", rest)]
    decl = re.findall(r"^static SEAL: ", rest, re.M)
    if len(seal_uses) != len(decl) or len(decl) != 1:
        errs.append("image_io: SEAL must be a private static touched only by seal_key")
    if not re.search(r"^static SEAL: SpinLock<Option<SealKey>> =", io, re.M):
        errs.append("image_io: SEAL must hold the opaque SealKey")
    if re.search(r"pub[^\n]*static SEAL", io):
        errs.append("image_io: SEAL must not be pub")
    # The raw host key: only into SealKey::from_host (which wipes it).
    allowed = (r"Some\(mut host\) => SealKey::from_host\(&mut host\),",)
    for u in [l.strip() for l in body.split("\n") if re.search(r"\bhost\b", l)]:
        if not any(re.fullmatch(a, u) for a in allowed):
            errs.append(f"image_io: raw host key used as `{u}`")
    if not any(re.search(a, body) for a in allowed):
        errs.append("image_io: expected raw host key to feed SealKey::from_host")
    # The cached derivation root must never leave seal_key. In particular,
    # the result and the authenticated trailer must use the caller's ID.
    compact = re.sub(r"\s+", "", body)
    expected = ("{letmutg=SEAL.lock();ifg.is_none(){*g=Some(matchhal::boot::host_key::take(){"
                "Some(muthost)=>SealKey::from_host(&muthost),"
                "None=>SealKey::try_from_entropy(hal::rng::try_hardware_entropy_u64).ok_or(-EAGAIN)?,"
                "});}letroot=g.as_ref().ok_or(-EAGAIN)?;Ok((root.tenant(principal.get()),principal.get()))}")
    if (compact != expected or
            not re.match(r"\s*fn seal_key\(principal: core::num::NonZeroU64\) -> Result<\(SealKey, u64\), i64>", sig)):
        errs.append("image_io: unexpected root use or tenant key derivation")
    # SealKey: the type-level no-export marker must stay opaque.
    ss0 = src[SEAL_RS]
    if not re.search(r"(?<!\])\npub struct SealKey\(\[u8; 32\]\);", ss0):
        errs.append("snapshot_seal: SealKey must be `pub struct SealKey([u8; 32]);` (private field, no derives)")
    for m in re.finditer(r"impl(?:<[^>]*>)?\s+([^{]*?)\s+for\s+([^{\s]+)", ss0):
        if "SealKey" in m.group(2) and m.group(1).strip() != "Drop":
            errs.append(f"snapshot_seal: unexpected `impl {m.group(1)} for SealKey`")
    _, drop_b = fn_body(ss0, "drop")
    if re.sub(r"\s+", "", drop_b or "") != "{hal::rng::wipe_bytes(&mutself.0);}":
        errs.append("snapshot_seal: SealKey::drop must wipe")
    for bound in ("Clone", "core::fmt::Debug", "core::fmt::Display", "core::ops::Deref", "AsRef<[u8]>", "Into<[u8; 32]>"):
        if not re.search(r"\w+: " + re.escape(bound) + ";", ss0):
            errs.append(f"snapshot_seal: NO_EXPORT no longer denies {bound}")
    _, authority = fn_body(io, "current_principal")
    if re.sub(r"\s+", "", authority or "") != "{cur_proc().lock().as_ref().and_then(|p|p.snapshot_principal).ok_or(-EPERM)}":
        errs.append("image_io: principal must come from the active process, fail closed")
    if len(re.findall(r"\bseal_key\(", rest)) != 3:  # declaration and two callers
        errs.append("image_io: unexpected number of key derivation sites")
    for name in ("export", "import_inner"):
        _, b = fn_body(rest, name)
        if not b or b.count("let principal = current_principal()?;") != 1 or b.count("principal =") != 1 or b.count("let (seal_k, tenant) = seal_key(principal)?;") != 1:
            errs.append(f"image_io::{name}: expected key derivation from caller principal")
            continue
        for m in re.finditer(r"\bseal_k\b", b):
            left, right = b[:m.start()], b[m.end():]
            ok = (
                (left.endswith('let (') and right.startswith(', tenant) = seal_key(principal)?;'))
                or (left.endswith(('snapshot_seal::seal_owned(&', 'snapshot_seal::open(&')) and right.startswith(', '))
                or (left.endswith('drop(') and right.startswith(');'))
            )
            if not ok:
                errs.append(f"image_io::{name}: unrecognized sealing key use")
        operation = ("let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);"
                     if name == "export" else "let opened = snapshot_seal::open(&seal_k, tenant, sealed);")
        sequence = ("let (seal_k, tenant) = seal_key(principal)?;", operation, "drop(seal_k);")
        if not re.search(r"\s*".join(map(re.escape, sequence)), b):
            errs.append(f"image_io::{name}: expected uninterrupted derivation, use and observed wipe")
    # snapshot_seal: key reaches only the HMAC constructor.
    ss = src[SEAL_RS]
    sinks = {"seal_owned": ("hmac_sha256", ","), "open": ("mac", ","),
             "hmac_sha256": ("mac", ","),
             "mac": ("<HmacSha256 as Mac>::new_from_slice", ")")}
    for fname, (callee, delimiter) in sinks.items():
        _, b = fn_body(ss, fname)
        if b is None:
            errs.append(f"snapshot_seal: {fname} not found")
            continue
        for m in re.finditer(r"\b(key|host)\b", b):
            ctx = b[max(0, m.start() - 40) : m.end() + 5]
            # Match this occurrence, not an allowed use in the same window.
            after = b[m.end():]
            after = after[2:] if after.startswith(".0") else after
            if not (re.search(r"(?<![\w:])" + re.escape(callee) + r"\(\s*&?\Z", b[:m.start()])
                    and after.lstrip().startswith(delimiter)):
                errs.append(f"snapshot_seal::{fname}: key used outside HMAC: ...{ctx.strip()}...")
    _, tb = fn_body(ss, "tenant")
    if tb is None or re.sub(r"\s+", "", tb).replace("],))", "]))") != '{Self(hmac_sha256(&self.0,&[b"",&tenant.to_le_bytes()]))}':
        errs.append("snapshot_seal: SealKey::tenant must only feed self.0 to HMAC")
    _, fh = fn_body(ss, "from_host")
    if fh is None or re.sub(r"\s+", "", fh) != '{letk=Self(hmac_sha256(host,&[b""]));hal::rng::wipe_bytes(host);k}':
        errs.append("snapshot_seal: SealKey::from_host must HMAC then wipe the raw host key")
    if False:
        errs.append("snapshot_seal: SealKey::tenant must only feed self.0 to HMAC")
    if len(re.findall(r"\.0\b", ss)) != len(re.findall(r"(?:key|self)\.0\b", ss)):
        errs.append("snapshot_seal: unexpected tuple-field read")
    return errs


MUTANTS = [
    (IMAGE_IO, "hal::rng::try_hardware_entropy_u64", "|| Some(0)", "ephemeral root seeded with constants"),
    (IMAGE_IO, "let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);",
     "let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE); if sealed.is_none() { return Err(-ENOMEM); }",
     "export error returns before drop"),
    (IMAGE_IO, "let opened = snapshot_seal::open(&seal_k, tenant, sealed);",
     "let opened = snapshot_seal::open(&seal_k, tenant, sealed); if opened.is_err() { return Err(-EINVAL); }",
     "import error returns before drop"),
    ('crates/kernel/src/linux_abi.rs', 'matches!(args.a2, RK_SNAP_EXPORT | RK_SNAP_IMPORT)',
     'matches!(args.a2, RK_SNAP_EXPORT)', 'unassigned import reaches usercopy'),
    (IMAGE_IO, "(root.tenant(principal.get()), principal.get())", "(root.tenant(1), principal.get())", "fixed principal KDF"),
    (IMAGE_IO, ".and_then(|p| p.snapshot_principal)", ".and_then(|_| core::num::NonZeroU64::new(1))", "fixed caller identity"),
    ("crates/hal/src/rng.rs", "core::ptr::write_volatile(byte, 0)", "core::ptr::write(byte, 0)", "ordinary store instead of volatile"),
    ("crates/hal/src/rng.rs", "core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);", "", "compiler fence omitted"),
    ("crates/hal/src/rng.rs", "for byte in bytes {", "for byte in bytes.iter_mut().skip(1) {", "first secret byte retained"),
    (UEFI, "unsafe { core::ptr::write_volatile(b, 0) };", "let _ = b;", "firmware buffer wipe omitted"),
    (SEAL_RS, "        hal::rng::wipe_bytes(host);\n", "", "raw host key wipe omitted"),
    (SEAL_RS, "        hal::rng::wipe_bytes(&mut self.0);\n", "", "SealKey drop wipe omitted"),
    (SEAL_RS, "mac(key, parts).finalize()", "{ let m = mac(key, parts); let _copy = key; m }.finalize()",
     "key copied immediately after the legitimate MAC call"),
    (IMAGE_IO, "fn seal_key(principal:", "pub fn seal_key(principal:", "seal_key exported"),
    (IMAGE_IO, "    let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);",
     "    let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE); let _copy = &seal_k;", "key borrowed next to an allowed seal call"),
    (SEAL_RS, "    body.extend_from_slice(&tag);", "    body.extend_from_slice(&tag);\n    body.extend_from_slice(&key.0);",
     "seal appends the key to the image"),
    (IMAGE_IO, "Some(mut host) => SealKey::from_host(&mut host),", "Some(host) => SealKey::from_bytes(host),", "raw host key stored unwiped"),
    (SEAL_RS, "pub struct SealKey([u8; 32]);", "#[derive(Clone)]\npub struct SealKey([u8; 32]);", "SealKey derives Clone"),
    (SEAL_RS, "pub struct SealKey([u8; 32]);", "pub struct SealKey(pub [u8; 32]);", "SealKey field made public"),
    (SEAL_RS, "impl Drop for SealKey {", "impl AsRef<[u8]> for SealKey { fn as_ref(&self) -> &[u8] { &self.0 } }\nimpl Drop for SealKey {", "SealKey gains AsRef"),
    (SEAL_RS, "        NoDebug: core::fmt::Debug;\n", "", "NO_EXPORT stops denying Debug"),
]


def load():
    return {rel: (ROOT / rel).read_text() for rel in rs_files()}


def main():
    files = load()
    errs = check(files)
    for e in errs:
        print("FAIL", e)
    if errs:
        sys.exit(1)
    print("[secret-flow] OK: host key set once by loader, taken once by seal_key, opaque SealKey, only HMAC tags leave")
    if "--mutants" in sys.argv:
        bad = 0
        for rel, old, new, what in MUTANTS:
            if files[rel].count(old) != 1:
                print(f"FAIL mutant '{what}': pattern not found exactly once in {rel}")
                bad = 1
                continue
            m = dict(files)
            m[rel] = files[rel].replace(old, new)
            if check(m):
                print(f"[secret-flow] killed mutant: {what}")
            else:
                print(f"FAIL mutant survived: {what}")
                bad = 1
        sys.exit(bad)


if __name__ == "__main__":
    main()
