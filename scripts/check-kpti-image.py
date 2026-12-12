#!/usr/bin/env python3
"""KP-1 trusted-input check on the *built* UEFI kernel image.

`paging::kpti::build` maps into every user root exactly the pages that
overlap the `.kentry` and `.kdata` spans reported by `highhalf::section`
(Verus `kpti_plan::{in_span, span_bounds}`). That plan is only as good as the
spans themselves, so this checks the image that boots:

  0. Only .text and .kentry carry PE execute permission. Neither is writable.
     This checks linked metadata, not permissions in live page tables.
  1. `.kentry` / `.kdata` exist, start page-aligned, are non-empty, and no
     other section shares any page of their page-rounded spans (otherwise
     the shadow tables would expose unrelated kernel code or data).
  2. Every function placed in `.kentry` by the source (`link_section =
     ".kentry"` naked stubs) is in the `.kentry` section of the binary, and
     every public symbol in `.kentry` is one of them (nothing else leaks in).
  3. `.kdata` contributors in the source are exactly the reviewed allowlist
     (entry CPU slots, TSS/GDT/IDT, KPTI fatal-path words); a new `.kdata`
     static fails until it is reviewed and added here.
  4. `.kdata` is at most KDATA_MAX_PAGES pages (size bound on what is
     exposed under the user CR3).
  5. `rk_kpti_ring0_fatal` (no_mangle, so outside verify-entry-asm.py's stub
     set) runs under the user CR3 until its `mov cr3`: it must start with
     `cli`, and before that write touch memory only through RIP-relative
     loads inside `.kdata`, never write memory or the stack (no push/call),
     and only branch within itself; the CR3 value comes from such a load.

`--selftest` runs mutants of the parsed image facts and requires each to fail.
With `--stamp`, after every check passed the validated `.kentry`/`.kdata`
(rva, size) are written into the image's `paging::kpti::KPTI_EXPECT` record
(found by its 16-byte magic, which must occur exactly once, inside a
section's raw data); the kernel panics at boot if its runtime spans differ.

usage: scripts/check-kpti-image.py [--selftest] [--stamp] [EFI [PDB]]
"""
import os, re, struct, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REL = os.path.join(ROOT, "target/x86_64-unknown-uefi/release")
PAGE = 4096
KDATA_MAX_PAGES = 32
KDATA_ALLOW = {"ENTRY_CPU", "KPTI_FATAL_CR3", "KPTI_FATAL_OWNER", "AP_GDT",
               "AP_TSS", "TSS", "GDT", "IDT"}


class Fail(Exception):
    pass


def sections(efi):
    out = subprocess.run(["llvm-readobj", "--sections", efi], capture_output=True,
                         text=True, check=True).stdout
    secs = []
    for name, vsz, va in re.findall(
            r"Name: (\S+).*?\n\s*VirtualSize: (0x[0-9A-Fa-f]+)\s*\n\s*VirtualAddress: (0x[0-9A-Fa-f]+)",
            out, re.S):
        secs.append((name, int(va, 16), int(vsz, 16)))
    return secs


def check_linked_code(img, secs):
    """Cross-check LLVM section facts with the COFF table, including unnamed slots."""
    if len(img) < 64 or img[:2] != b'MZ':
        raise Fail('missing DOS header')
    pe = struct.unpack_from('<I', img, 60)[0]
    if pe + 24 > len(img) or img[pe:pe + 4] != b'PE\0\0':
        raise Fail('missing PE header')
    count, optional = struct.unpack_from('<H12xH', img, pe + 6)
    table = pe + 24 + optional
    if count != len(secs) or table + 40 * count > len(img):
        raise Fail('incomplete section inventory')
    seen = set()
    code = {'.text', '.kentry'}
    for i, (name, va, size) in enumerate(secs):
        at = table + 40 * i
        raw, length, rva, flags = struct.unpack_from('<8sII20xI', img, at)
        if (raw != name.encode().ljust(8, b'\0') or (length, rva) != (size, va)
                or name in seen):
            raise Fail(f'ambiguous section {name}')
        seen.add(name)
        execute, write = flags & 0x20000000, flags & 0x80000000
        if bool(execute) != (name in code) or (execute and write):
            raise Fail(f'unexpected PE permissions for {name}: {flags:#x}')
        if name in code and (not size or va % PAGE):
            raise Fail(f'empty or unaligned code section {name}')
    if not code <= seen:
        raise Fail('missing executable section')
    return table


def test_linked_code(img, secs, table):
    for name, mask in [('.text', 0x80000000), ('.kentry', 0x80000000),
                       ('.kdata', 0x20000000), ('.text', 0x20000000)]:
        at = table + 40 * next(i for i, s in enumerate(secs) if s[0] == name) + 36
        mutant = bytearray(img)
        flags = struct.unpack_from('<I', img, at)[0]
        struct.pack_into('<I', mutant, at, flags ^ mask)
        try:
            check_linked_code(mutant, secs)
        except Fail:
            print(f'  KILLED   {name} permission flip {mask:#x}')
        else:
            raise Fail(f'survived {name} permission flip {mask:#x}')


def publics(pdb, secs):
    pub = subprocess.run(["llvm-pdbutil", "dump", "--publics", pdb],
                         capture_output=True, text=True, check=True).stdout
    by = {}
    for n, s, o in re.findall(r"`([^`]*)`\s*\n\s*flags = [^,]*, addr = (\d+):(\d+)", pub):
        i = int(s) - 1  # PDB section numbers are 1-based
        if 0 <= i < len(secs):
            by.setdefault(secs[i][0], []).append((n, secs[i][1] + int(o)))
    return by


def source_items():
    """(kentry fn names, kdata static names) from `link_section` attributes."""
    kentry, kdata, macros, optional = set(), set(), set(), set()
    for d, _ds, fs in os.walk(os.path.join(ROOT, "crates")):
        if "/target" in "/" + os.path.relpath(d, ROOT):  # not ROOT's own path (a checkout may live under target/)
            continue
        for f in fs:
            if not f.endswith(".rs"):
                continue
            lines = open(os.path.join(d, f), encoding="utf-8").read().splitlines()
            for k, l in enumerate(lines):
                mm = re.match(r"\s*macro_rules! (\w+)", l)
                if mm:
                    body = "\n".join(lines[k:k + 40])
                    if re.search(r'link_section = "\.kentry"', body) and re.search(r"fn \$(\w+)", body):
                        macros.add(mm.group(1))
            for k, l in enumerate(lines):
                for mac in macros:
                    im = re.match(rf"\s*{mac}!\((\w+)", l)
                    if im:
                        kentry.add(im.group(1))
            for k, l in enumerate(lines):
                m = re.search(r'link_section = "\.(kentry|kdata)"', l)
                if not m or l.lstrip().startswith("//"):
                    continue
                for nxt in lines[k + 1:k + 8]:
                    if m.group(1) == "kentry":
                        fm = re.search(r"\bfn (\w+)", nxt)
                        if fm:
                            # cfg-gated stubs (test features) may be absent.
                            gated = any("#[cfg(" in x for x in lines[max(0, k - 4):k])
                            (optional if gated else kentry).add(fm.group(1))
                            break
                    else:
                        sm = re.search(r"\bstatic (?:mut )?(\w+)", nxt)
                        if sm:
                            kdata.add(sm.group(1))
                            break
    return (kentry, optional), kdata


def image_base(efi):
    hdr = subprocess.run(["objdump", "-h", efi], capture_output=True, text=True, check=True).stdout
    m = re.search(r"^\s*\d+ \.text\s+[0-9a-f]+\s+([0-9a-f]+)", hdr, re.M)
    return int(m.group(1), 16)


def disasm(efi, start, stop):
    out = subprocess.run(["objdump", "-d", "-M", "intel", "--no-show-raw-insn",
                          f"--start-address={start}", f"--stop-address={stop}", efi],
                         capture_output=True, text=True, check=True).stdout
    ins = []
    for line in out.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+(.*)$", line)
        if m and m.group(2).strip() not in ("", "int3", "nop") and not m.group(2).startswith("(bad)"):
            ins.append((int(m.group(1), 16), m.group(2).strip()))
    return ins


def check_fatal(ins, kdata, fn_lo, fn_hi):
    """Contract 5 over the disassembly `ins` of rk_kpti_ring0_fatal."""
    if not ins or ins[0][1] != "cli":
        raise Fail("rk_kpti_ring0_fatal: first instruction is not cli")
    loaded = set()
    for va, t in ins:
        mn = t.split()[0]
        ops = t[len(mn):].split("#")[0].strip()
        if re.match(r"mov\s+cr3,", t):
            src = ops.split(",")[1].strip()
            if src not in loaded:
                raise Fail(f"rk_kpti_ring0_fatal: CR3 loaded from {src}, not a .kdata slot")
            return
        if mn in ("push", "call", "pushf", "pushfq", "int", "syscall", "sti", "iretq", "ret"):
            raise Fail(f"rk_kpti_ring0_fatal: `{t}` before the CR3 switch")
        if "PTR" in ops:
            dst, _, _src = ops.partition(",")
            if "PTR" in dst and mn not in ("cmp", "test"):
                raise Fail(f"rk_kpti_ring0_fatal: memory write `{t}` under the user CR3")
            c = re.search(r"#\s*0x([0-9a-f]+)", t)
            if "[rip" not in ops or not c or not (kdata[0] <= int(c.group(1), 16) < kdata[1]):
                raise Fail(f"rk_kpti_ring0_fatal: `{t}` reads outside .kdata under the user CR3")
            if mn == "mov":
                loaded.add(dst.strip())
        elif mn.startswith("j"):
            tgt = int(ops.split()[0], 16)
            if not fn_lo <= tgt < fn_hi:
                raise Fail(f"rk_kpti_ring0_fatal: `{t}` leaves the stub under the user CR3")
        if mn == "mov" and ops.split(",")[0].strip() in loaded and "PTR" not in ops:
            loaded.discard(ops.split(",")[0].strip())
    raise Fail("rk_kpti_ring0_fatal: no CR3 switch")


def stub_name(symbol):
    if not symbol.startswith('_R'):
        return symbol
    # A disambiguator can contain a decimal length that happens to match
    # the remaining bytes. Parse the entire v0 path, never guess a suffix.
    path = subprocess.run(['llvm-cxxfilt', symbol], check=True, text=True,
                          capture_output=True).stdout.strip()
    if not re.fullmatch(r'(?:[A-Za-z_]\w*::)+[A-Za-z_]\w*', path):
        raise Fail(f'unrecognized .kentry Rust symbol: {symbol}')
    return path.rsplit('::', 1)[1]


def check(secs, pubs, src_kentry, src_kdata):
    src_kentry, optional = src_kentry
    span = {}
    for want in (".kentry", ".kdata"):
        hits = [s for s in secs if s[0] == want]
        if len(hits) != 1:
            raise Fail(f"{want}: expected exactly one section, found {len(hits)}")
        _n, va, sz = hits[0]
        if va % PAGE or sz == 0:
            raise Fail(f"{want}: start {va:#x} not page aligned or empty (size {sz:#x})")
        lo, hi = va, (va + sz + PAGE - 1) // PAGE * PAGE
        span[want] = (lo, hi)
        for n, v2, s2 in secs:
            if n != want and v2 < hi and lo < v2 + max(s2, 1):
                raise Fail(f"{n} [{v2:#x}, {v2 + s2:#x}) shares a page with {want} [{lo:#x}, {hi:#x})")
    if (span[".kdata"][1] - span[".kdata"][0]) // PAGE > KDATA_MAX_PAGES:
        raise Fail(f".kdata spans more than {KDATA_MAX_PAGES} pages")
    got = {}
    for n, va in pubs.get(".kentry", []):
        short = stub_name(n)
        if short not in src_kentry and short not in optional:
            raise Fail(f".kentry holds {n}, which is not a source `.kentry` stub")
        got[short] = va
    missing = sorted(src_kentry - set(got))
    if missing:
        raise Fail(f"source `.kentry` stubs not in the binary's .kentry: {missing}")
    extra = sorted(src_kdata - KDATA_ALLOW)
    if extra:
        raise Fail(f"unreviewed `.kdata` statics (mapped under the user CR3): {extra}")
    gone = sorted(KDATA_ALLOW - src_kdata)
    if gone:
        raise Fail(f"allowlisted `.kdata` statics no longer in the source (update the list): {gone}")
    return len(got), span


MAGIC = (0x3150_5845_4954_504b).to_bytes(8, "little") + (0x6d61_7473_2d31_506b).to_bytes(8, "little")


def stamp(efi, secs):
    out = subprocess.run(["llvm-readobj", "--sections", efi], capture_output=True,
                         text=True, check=True).stdout
    raw = [(int(a, 16), int(b)) for b, a in re.findall(
        r"RawDataSize: (\d+)\s*\n\s*PointerToRawData: (0x[0-9A-Fa-f]+)", out)]
    img = bytearray(open(efi, "rb").read())
    hits = [m.start() for m in re.finditer(re.escape(MAGIC), bytes(img))]
    if len(hits) != 1:
        raise Fail(f"KPTI_EXPECT magic found {len(hits)} times (want exactly 1)")
    at = hits[0]
    if not any(p <= at and at + 56 <= p + n for p, n in raw):
        raise Fail("KPTI_EXPECT magic outside every section's raw data")
    state = int.from_bytes(img[at + 16:at + 24], "little")
    if state not in (0, 1):
        raise Fail(f"KPTI_EXPECT state word {state} (not a stamp record)")
    ke = next(s for s in secs if s[0] == ".kentry")
    kd = next(s for s in secs if s[0] == ".kdata")
    vals = [1, ke[1], ke[2], kd[1], kd[2]]
    img[at + 16:at + 56] = b"".join(v.to_bytes(8, "little") for v in vals)
    open(efi, "wb").write(img)
    return vals


def main():
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    efi = args[0] if args else os.path.join(REL, "boot-uefi.efi")
    pdb = args[1] if len(args) > 1 else os.path.join(REL, "boot_uefi.pdb")
    secs = sections(efi)
    with open(efi, 'rb') as f:
        img = f.read()
    table = check_linked_code(img, secs)
    if '--selftest' in sys.argv:
        test_linked_code(img, secs, table)
    pubs = publics(pdb, secs)
    sk, sd = source_items()
    base = image_base(efi) - next(s for s in secs if s[0] == ".text")[1]
    ke = sorted(va for _n, va in pubs.get(".kentry", []))
    fatal = [va for n, va in pubs.get(".kentry", []) if n == "rk_kpti_ring0_fatal"]
    fins, kd, flo, fhi = [], (0, 0), 0, 0
    try:
        n, span = check(secs, pubs, sk, sd)
        if len(fatal) != 1:
            raise Fail("rk_kpti_ring0_fatal not found in .kentry")
        flo = base + fatal[0]
        nxt = [v for v in ke if v > fatal[0]]
        fhi = base + (nxt[0] if nxt else span[".kentry"][1])
        kd = (base + span[".kdata"][0], base + span[".kdata"][1])
        fins = disasm(efi, flo, fhi)
        check_fatal(fins, kd, flo, fhi)
    except Fail as e:
        print(f"check-kpti-image: FAIL: {e}", file=sys.stderr)
        sys.exit(1)
    if "--stamp" in sys.argv:
        try:
            v = stamp(efi, secs)
        except Fail as e:
            print(f"check-kpti-image: FAIL: {e}", file=sys.stderr)
            sys.exit(1)
        print(f"check-kpti-image: stamped .kentry rva {v[1]:#x}+{v[2]:#x}, .kdata rva {v[3]:#x}+{v[4]:#x}")
    print(f"check-kpti-image: ok: {n} .kentry stubs, .kentry {span['.kentry'][0]:#x}..{span['.kentry'][1]:#x}, "
          f".kdata {span['.kdata'][0]:#x}..{span['.kdata'][1]:#x} ({len(sd)} reviewed statics)")
    if "--selftest" in sys.argv:
        if stub_name('_RNvNtNtCs6hhLO29aNA5_3hal4trap6x86_647isr_nmi') != 'isr_nmi':
            raise Fail('ambiguous crate disambiguator hid the NMI stub')
        def sec_edit(name, f):
            return [f(s) if s[0] == name else s for s in secs]
        ke = next(s for s in secs if s[0] == ".kentry")
        mutants = {
            ".kdata misaligned": (sec_edit(".kdata", lambda s: (s[0], s[1] + 8, s[2])), pubs, sk, sd),
            ".text shares a .kentry page": (secs + [(".x", ke[1] + ke[2], 8)], pubs, sk, sd),
            "non-stub symbol in .kentry": (secs, {**pubs, ".kentry": pubs[".kentry"] + [("_RNv3hal6secret", ke[1])]}, sk, sd),
            "non-stub with allowed suffix": (secs, {**pubs, ".kentry": pubs[".kentry"] + [("_RNvC3hal11bad7isr_nmi", ke[1])]}, sk, sd),
            "stub left in .text": (secs, {**pubs, ".kentry": pubs[".kentry"][1:]}, sk, sd),
            "unreviewed .kdata static": (secs, pubs, sk, sd | {"KEY_MATERIAL"}),
            ".kdata too large": (sec_edit(".kdata", lambda s: (s[0], s[1], (KDATA_MAX_PAGES + 1) * PAGE)), pubs, sk, sd),
        }
        def fm(f):
            return ("fatal", [f(i) for i in fins])
        cr3i = next(k for k, (_v, t) in enumerate(fins) if t.startswith("mov    cr3"))
        mutants.update({
            "fatal: cli dropped": ("fatal", fins[1:]),
            "fatal: push before cr3": ("fatal", fins[:1] + [(0, "push   rax")] + fins[1:]),
            "fatal: read outside .kdata": fm(lambda i: (i[0], re.sub(r"# 0x[0-9a-f]+", f"# {kd[1]:#x}", i[1]))),
            "fatal: cr3 from a register not loaded": ("fatal", fins[:cr3i] + [(0, "mov    cr3,rbx")] + fins[cr3i + 1:]),
            "fatal: jump out before cr3": ("fatal", fins[:1] + [(0, f"jmp    {fhi:x}")] + fins[1:]),
        })
        bad = 0
        for name, m in mutants.items():
            try:
                if m[0] == "fatal":
                    check_fatal(m[1], kd, flo, fhi)
                    print(f"  SURVIVED {name}", file=sys.stderr)
                    bad += 1
                    continue
                check(*m)
                print(f"  SURVIVED {name}", file=sys.stderr)
                bad += 1
            except Fail:
                print(f"  KILLED   {name}")
        if bad:
            sys.exit(1)


if __name__ == "__main__":
    main()
