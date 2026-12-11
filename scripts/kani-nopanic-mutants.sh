#!/usr/bin/env bash
# Panic-freedom gate for userspace-reachable decoders (ELF loader validators,
# linux_abi argument checks): run the Kani harnesses, then mutants that each
# must be KILLED, then the static no-panic lint and its own mutants.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-nopanic-mutants.sh
#   (or locally with cargo-kani installed). Exit 1 on any failure/survivor.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
T=${TMPDIR:-/tmp}/rk-nopanic; mkdir -p "$T"
ELF=crates/kernel/src/elf.rs
ELFC=crates/kernel/src/elf_check.rs ARG=crates/kernel/src/linux_abi/argcheck.rs
DEC=crates/kernel/src/linux_abi/decode.rs PRC=crates/kernel/src/linux_abi/prctl.rs
cp $ELF "$T/elf.rs"; cp $ELFC "$T/elf_check.rs"; cp $ARG "$T/argcheck.rs"; cp $DEC "$T/decode.rs"; cp $PRC "$T/prctl.rs"
restore() { cp "$T/elf.rs" $ELF; cp "$T/elf_check.rs" $ELFC; cp "$T/argcheck.rs" $ARG; cp "$T/decode.rs" $DEC; cp "$T/prctl.rs" $PRC; }
trap restore EXIT
rc=0
kani() { cargo kani -p kernel --lib --output-format terse --harness "$1" >"$2" 2>&1; }
HV=prove_elf_validate_panic_free HE=prove_elf_ehdr_parse_panic_free HP=prove_elf_load_phdr_panic_free_and_bounded HA=prove_argcheck_total_and_exact
HR=linux_abi::decode::proofs::prove_le_readers_total_and_exact HC=linux_abi::decode::proofs::prove_cmsg_walk_in_bounds
HI=linux_abi::decode::proofs::prove_iovec_total_exact HEP=linux_abi::decode::proofs::prove_epoll_ioctl_args_exact
HPR=linux_abi::prctl::proofs::prove_prctl_total_and_sticky
for h in $HV $HE $HP $HA $HR $HC $HI $HEP $HPR; do
  if kani $h "$T/base-$h.log"; then echo "BASE $h OK"; else echo "BASE $h FAIL"; tail -20 "$T/base-$h.log"; rc=1; fi
done
mut() { # name file harness python
  restore
  python3 - "$2" "$4" <<'PY' || { echo "$1 APPLY-FAILED"; rc=1; return; }
import sys
p=sys.argv[1]; s=open(p).read(); exec(sys.argv[2]); open(p,'w').write(s)
PY
  if kani "$3" "$T/mut-$1.log"; then echo "$1 SURVIVED"; rc=1; else echo "$1 KILLED"; fi
}
mut E1-no-wx $ELFC $HV 'a="    if (flags & FLAG_WRITABLE) != 0 && (flags & FLAG_NO_EXECUTE) == 0 {"
assert s.count(a)==1; s=s.replace(a,"    if false {",1)'
mut E2-skip-phdrs $ELF $HV 'a="    for i in 0..h.phnum {\n        read_load_phdr(image, h.phoff, h.phentsize, i, h.load_bias)?;\n    }\n"
assert a in s; s=s.replace(a,"",1)'
mut E3-file-bounds $ELFC $HP 'a="        Some(e) if e <= image_len => {}"
assert s.count(a)==1; s=s.replace(a,"        Some(e) if e <= image_len + 8 => {}",1)'
mut E4-phdr-off-overflow $ELFC $HP 'a="    let d = match i.checked_mul(phentsize) {"
assert s.count(a)==1; s=s.replace(a,"    let d = match Some(i * phentsize) {",1)'
mut A1-iovcnt $ARG $HA 'a="if n > UIO_MAXIOV {"
assert a in s; s=s.replace(a,"if n >= UIO_MAXIOV {",1)'
mut A2-getrandom $ARG $HA 'a="        || flags & (GRND_RANDOM | GRND_INSECURE) == (GRND_RANDOM | GRND_INSECURE)\n"
assert a in s; s=s.replace(a,"",1)'
mut A3-file-pos $ARG $HA 'a="if (pos as i64) < 0 {"
assert a in s; s=s.replace(a,"if (pos as i64) < -1 {",1)'
mut D1-reader-unchecked $DEC $HR 'a="    match o.checked_add(N).and_then(|e| b.get(o..e)) {"
assert s.count(a)==1; s=s.replace(a,"    match Some(&b[o..o + N]) {",1)'
mut D2-reader-wrong-order $DEC $HR 'a="    u64::from_le_bytes(bytes(b, o))"
assert s.count(a)==1; s=s.replace(a,"    u64::from_be_bytes(bytes(b, o))",1)'
mut D3-cmsg-len-past-end $DEC $HC 'a="    if clen < 16 || clen > left as u64 {"
assert s.count(a)==1; s=s.replace(a,"    if clen < 16 || clen > left as u64 + 8 {",1)'
mut D4-cmsg-short-len $DEC $HC 'a="    if clen < 16 || clen > left as u64 {"
assert s.count(a)==1; s=s.replace(a,"    if clen > left as u64 {",1)'
mut D5-cmsg-unaligned-next $DEC $HC 'a="    *off = o + ((clen + 7) & !7);"
assert s.count(a)==1; s=s.replace(a,"    *off = o + clen;",1)'
mut D6-iovec-no-ssize-cap $DEC $HI 'a="            Some(t) if t <= i64::MAX as u64 => t,"
assert s.count(a)==1; s=s.replace(a,"            Some(t) => t,",1)'
mut D7-iovec-wrapping-sum $DEC $HI 'a="        total = match total.checked_add(len) {"
assert s.count(a)==1; s=s.replace(a,"        total = match Some(total.wrapping_add(len)) {",1)'
mut D8-iovec-stride $DEC $HI 'a="    let o = i.saturating_mul(16);"
assert s.count(a)==1; s=s.replace(a,"    let o = i.saturating_mul(8);",1)'
mut D11-iovec-partial-entry $DEC $HI 'a="    if raw.len() / 16 <= i {"
assert s.count(a)==1; s=s.replace(a,"    if raw.len() <= i {",1)'
mut D9-epoll-unpacked $DEC $HEP 'a="    (u32_at(ev, 0), u64_at(ev, 4))"
assert s.count(a)==1; s=s.replace(a,"    (u32_at(ev, 0), u64_at(ev, 8))",1)'
mut D10-ioctl-low-byte $DEC $HEP 'a="    i32_at(arg, 0) != 0"
assert s.count(a)==1; s=s.replace(a,"    arg.first().copied().unwrap_or(0) != 0",1)'
mut A4-statx-reserved $ARG $HA 'a=" || mask as u32 & 0x8000_0000 != 0"
assert s.count(a)==1; s=s.replace(a,"",1)'
mut A5-statx-sync-both $ARG $HA 'a=" || f & 0x6000 == 0x6000"
assert s.count(a)==1; s=s.replace(a,"",1)'
mut P1-pdeathsig-range $PRC $HPR 'a="            if a2 > 64 {"
assert s.count(a)==1; s=s.replace(a,"            if a2 > 255 {",1)'
mut P2-nnp-clearable $PRC $HPR 'a="            st.no_new_privs = true;"
assert s.count(a)==1; s=s.replace(a,"            st.no_new_privs = false;",1)'
mut P3-ambient-raise-ok $PRC $HPR 'a="        RAISE => -EPERM,"
assert s.count(a)==1; s=s.replace(a,"        RAISE => 0,",1)'
mut P4-seccomp-any-mode $PRC $HPR 'a="            if !matches!(a2, 1 | 2) {"
assert s.count(a)==1; s=s.replace(a,"            if a2 > 255 {",1)'
restore
python3 scripts/lint-syscall-panics.py || rc=1
python3 scripts/lint-syscall-panics.py --selftest || rc=1
echo "[kani-nopanic] $([[ $rc == 0 ]] && echo PASS || echo FAIL)"
exit $rc
