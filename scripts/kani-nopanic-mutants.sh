#!/usr/bin/env bash
# Panic-freedom gate for userspace-reachable decoders (ELF loader validators,
# linux_abi argument checks): run the Kani harnesses, then mutants that each
# must be KILLED, then the static no-panic lint and its own mutants.
# usage: RK_IMAGE=rk-kani scripts/cloud-qemu.sh --mem64 scripts/kani-nopanic-mutants.sh
#   (or locally with cargo-kani installed). Exit 1 on any failure/survivor.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; cd "$ROOT"
T=${TMPDIR:-/tmp}/rk-nopanic; mkdir -p "$T"
ELF=crates/kernel/src/elf.rs ARG=crates/kernel/src/linux_abi/argcheck.rs
cp $ELF "$T/elf.rs"; cp $ARG "$T/argcheck.rs"
restore() { cp "$T/elf.rs" $ELF; cp "$T/argcheck.rs" $ARG; }
trap restore EXIT
rc=0
kani() { cargo kani -p kernel --lib --output-format terse --harness "$1" >"$2" 2>&1; }
HV=prove_elf_validate_panic_free HE=prove_elf_ehdr_parse_panic_free HP=prove_elf_load_phdr_panic_free_and_bounded HA=prove_argcheck_total_and_exact
for h in $HV $HE $HP $HA; do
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
mut E1-no-wx $ELF $HV 'a="    if flags.is_wx_violation() {\n        return Err(\"ELF PT_LOAD violates W^X\");\n    }\n"
assert a in s; s=s.replace(a,"",1)'
mut E2-skip-phdrs $ELF $HV 'a="    for i in 0..h.phnum {\n        read_load_phdr(image, h.phoff, h.phentsize, i, h.load_bias)?;\n    }\n"
assert a in s; s=s.replace(a,"",1)'
mut E3-file-bounds $ELF $HP 'a=".is_none_or(|e| e > image.len())\n    {\n        return Err(\"ELF segment out of file bounds\");"
assert s.count(a)==1; s=s.replace(a,".is_none_or(|e| e > image.len() + 8)\n    {\n        return Err(\"ELF segment out of file bounds\");",1)'
mut E4-phdr-off-overflow $ELF $HP 'a="    let off = i\n        .checked_mul(phentsize)\n        .and_then(|d| phoff.checked_add(d))\n"
assert a in s; s=s.replace(a,"    let off = Some(phoff + i * phentsize)\n",1)'
mut A1-iovcnt $ARG $HA 'a="if iovcnt > UIO_MAXIOV {"
assert a in s; s=s.replace(a,"if iovcnt >= UIO_MAXIOV {",1)'
mut A2-getrandom $ARG $HA 'a="        || flags & (GRND_RANDOM | GRND_INSECURE) == (GRND_RANDOM | GRND_INSECURE)\n"
assert a in s; s=s.replace(a,"",1)'
mut A3-file-pos $ARG $HA 'a="if (pos as i64) < 0 {"
assert a in s; s=s.replace(a,"if (pos as i64) < -1 {",1)'
restore
python3 scripts/lint-syscall-panics.py || rc=1
python3 scripts/lint-syscall-panics.py --selftest || rc=1
echo "[kani-nopanic] $([[ $rc == 0 ]] && echo PASS || echo FAIL)"
exit $rc
