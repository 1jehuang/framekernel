#!/usr/bin/env python3
"""Structural every-path check: control-plane secrets never reach a tenant
(AGENTS.md invariant 4, "Secrets out of tenants").

The only control-plane secret the kernel holds is the snapshot sealing host
key (UEFI `RkSnapKey`, boot-services-only). Its whole flow is pinned here:

  loader   boot-uefi `load_host_key` -> `hal::boot::host_key::set`, followed
           by a volatile wipe of the firmware-facing buffer.
  slot     `hal::boot::host_key` (Kani `prove_host_key_taken_once_and_wiped`,
           Verus `next_state`): handed out at most once, slot wiped.
  derive   `image_io::seal_key` is the only `host_key::take` caller; the raw
           host key only feeds a domain-separated HMAC and is wiped. The
           derived key lives only in the private `SEAL` static, read only by
           `seal_key` (private fn).
  use      every `seal_key(principal)` result is bound as `(mut seal_k, tenant)` and `seal_k` is
           used only as the first argument of `snapshot_seal::seal_owned/open`
           and then wiped. Neither returns key bytes: `seal` emits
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
        if re.search(r"\btenant_key\(", s) and rel not in (IMAGE_IO, SEAL_RS):
            errs.append(f"{rel}: tenant_key used outside seal_key")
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
    if io.count("tenant_key(") != body.count("tenant_key("):
        errs.append("image_io: tenant_key outside seal_key")
    seal_uses = [m.start() for m in re.finditer(r"\bSEAL\b", rest)]
    decl = re.findall(r"^static SEAL: ", rest, re.M)
    if len(seal_uses) != len(decl) or len(decl) != 1:
        errs.append("image_io: SEAL must be a private static touched only by seal_key")
    if re.search(r"pub[^\n]*static SEAL", io):
        errs.append("image_io: SEAL must not be pub")
    # The raw host key: only into tenant_key, then wiped.
    allowed = (
        r"if let Some\(mut host\) = hal::boot::host_key::take\(\) \{",
        r'let k = snapshot_seal::hmac_sha256\(&host, &\[b""\]\);',
        r"host\.fill\(0\);",
        r"core::hint::black_box\(&host\);",
    )
    if not re.search(r"\s*".join(allowed), body):
        errs.append("image_io: expected raw host key derivation immediately followed by observed wipe")
    for u in [l.strip() for l in body.split("\n") if re.search(r"\bhost\b", l)]:
        if not any(re.fullmatch(a, u) for a in allowed):
            errs.append(f"image_io: raw host key used as `{u}`")
    # The cached derivation root must never leave seal_key. In particular,
    # the result and the authenticated trailer must use the caller's ID.
    compact = re.sub(r"\s+", "", body)
    if (compact.count("root") != 2 or compact.count("g.") != 1 or
            "letroot=g.get_or_insert_with(||{" not in compact or
            not re.search(r"\(snapshot_seal::tenant_key\(root,principal\.get\(\)\),principal\.get\(\),?\)\}\Z", compact)):
        errs.append("image_io: unexpected root use or tenant key derivation")
    _, authority = fn_body(io, "current_principal")
    if re.sub(r"\s+", "", authority or "") != "{cur_proc().lock().as_ref().and_then(|p|p.snapshot_principal).ok_or(-EPERM)}":
        errs.append("image_io: principal must come from the active process, fail closed")
    if len(re.findall(r"\bseal_key\(", rest)) != 3:  # declaration and two callers
        errs.append("image_io: unexpected number of key derivation sites")
    for name in ("export", "import_inner"):
        _, b = fn_body(rest, name)
        if not b or b.count("let principal = current_principal()?;") != 1 or b.count("principal =") != 1 or b.count("let (mut seal_k, tenant) = seal_key(principal);") != 1:
            errs.append(f"image_io::{name}: expected key derivation from caller principal")
            continue
        for m in re.finditer(r"\bseal_k\b", b):
            left, right = b[:m.start()], b[m.end():]
            ok = (
                (left.endswith('let (mut ') and right.startswith(', tenant) = seal_key(principal);'))
                or (left.endswith(('snapshot_seal::seal_owned(&', 'snapshot_seal::open(&')) and right.startswith(', '))
                or right.startswith('.fill(0);')
                or (left.endswith('core::hint::black_box(&') and right.startswith(');'))
            )
            if not ok:
                errs.append(f"image_io::{name}: unrecognized sealing key use")
        operation = ("let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);"
                     if name == "export" else "let opened = snapshot_seal::open(&seal_k, tenant, sealed);")
        sequence = ("let (mut seal_k, tenant) = seal_key(principal);", operation,
                    "seal_k.fill(0);", "core::hint::black_box(&seal_k);")
        if not re.search(r"\s*".join(map(re.escape, sequence)), b):
            errs.append(f"image_io::{name}: expected uninterrupted derivation, use and observed wipe")
    # snapshot_seal: key reaches only the HMAC constructor.
    ss = src[SEAL_RS]
    sinks = {"seal_owned": ("hmac_sha256", ","), "open": ("mac", ","),
             "tenant_key": ("hmac_sha256", ","), "hmac_sha256": ("mac", ","),
             "mac": ("<HmacSha256 as Mac>::new_from_slice", ")")}
    for fname, (callee, delimiter) in sinks.items():
        _, b = fn_body(ss, fname)
        if b is None:
            errs.append(f"snapshot_seal: {fname} not found")
            continue
        for m in re.finditer(r"\b(key|host)\b", b):
            ctx = b[max(0, m.start() - 40) : m.end() + 5]
            # Match this occurrence, not an allowed use in the same window.
            if not (re.search(r"(?<![\w:])" + re.escape(callee) + r"\(\s*\Z", b[:m.start()])
                    and b[m.end():].lstrip().startswith(delimiter)):
                errs.append(f"snapshot_seal::{fname}: key used outside HMAC: ...{ctx.strip()}...")
    return errs


MUTANTS = [
    (IMAGE_IO, "let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);",
     "let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE); if sealed.is_none() { return Err(-ENOMEM); }",
     "export error returns before wipe"),
    (IMAGE_IO, "let opened = snapshot_seal::open(&seal_k, tenant, sealed);",
     "let opened = snapshot_seal::open(&seal_k, tenant, sealed); if opened.is_err() { return Err(-EINVAL); }",
     "import error returns before wipe"),
    ('crates/kernel/src/linux_abi.rs', 'matches!(args.a2, RK_SNAP_EXPORT | RK_SNAP_IMPORT)',
     'matches!(args.a2, RK_SNAP_EXPORT)', 'unassigned import reaches usercopy'),
    (IMAGE_IO, "tenant_key(root, principal.get())", "tenant_key(root, 1)", "fixed principal KDF"),
    (IMAGE_IO, ".and_then(|p| p.snapshot_principal)", ".and_then(|_| core::num::NonZeroU64::new(1))", "fixed caller identity"),
    (UEFI, "unsafe { core::ptr::write_volatile(b, 0) };", "let _ = b;", "firmware buffer wipe omitted"),
    (IMAGE_IO, "            host.fill(0);", "", "raw host key wipe omitted"),
    (IMAGE_IO, "            core::hint::black_box(&host);", "", "raw host key wipe observation omitted"),
    (SEAL_RS, "mac(key, parts).finalize()", "{ let m = mac(key, parts); let _copy = key; m }.finalize()",
     "key copied immediately after the legitimate MAC call"),
    (IMAGE_IO, "fn seal_key(principal:", "pub fn seal_key(principal:", "seal_key exported"),
    (IMAGE_IO, "    let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE);",
     "    let sealed = snapshot_seal::seal_owned(&seal_k, tenant, body, MAX_IMAGE); let _copy = seal_k;", "key copied next to an allowed seal call"),
    (IMAGE_IO, "    let opened = snapshot_seal::open(&seal_k, tenant, sealed);\n    // Wipe the stack copy of the sealing key.\n    seal_k.fill(0);", "    let opened = snapshot_seal::open(&seal_k, tenant, sealed);", "import leaves the key stack copy unwiped"),
    (SEAL_RS, "    body.extend_from_slice(&tag);", "    body.extend_from_slice(&tag);\n    body.extend_from_slice(key);",
     "seal appends the key to the image"),
    (IMAGE_IO, "            host.fill(0);", "            SEAL_LEAK.lock().replace(host);", "raw host key stored"),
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
    print("[secret-flow] OK: host key set once by loader, taken once by seal_key, only HMAC tags leave")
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
