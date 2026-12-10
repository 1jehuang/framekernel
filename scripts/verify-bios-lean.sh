#!/usr/bin/env bash
# With no argument, build the actual release ELF GRUB receives. An explicit
# post-fixup ELF allows auditing a previously built debug or release artifact.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
export PATH="$HOME/.elan/bin:$PATH"
cd "$root"
case $# in
  0) scripts/build-usertests.sh
     BIOS_ELF_ONLY=1 RELEASE=1 scripts/build-bios-img.sh
     elf="$root/target/bios/x86_64-unknown-none/release/boot-bios" ;;
  1) elf=$(realpath "$1") ;;
  *) echo "usage: $0 [post-fixup Multiboot2 ELF]" >&2; exit 2 ;;
esac
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
cd proofs/lean  # select lean-toolchain via elan; no Lake dependency fetch
mkdir -p "$work/RkProofs"
export LEAN_PATH="$work"
for mod in BiosBV BiosImage BiosPaging BiosHandoff BiosPrologue BiosLoopCode BiosModeCode BiosBoot BiosGdt BiosCertificate BiosStart BiosPath BiosTables BiosTrace; do
  lean -DwarningAsError=true -o "$work/RkProofs/$mod.olean" "RkProofs/$mod.lean"
done
python3 "$root/scripts/bios-lean-image.py" "$elf" "$work/Witness.lean" --mutants "$work/mutants"
lean -DwarningAsError=true "$work/Witness.lean" | tee "$work/audit"
python3 - "$work/audit" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
m = re.search(r"'linkedHandoff' depends on axioms: \[([^\]]*)\]", text)
if not m:
    sys.exit('missing linked theorem axiom audit')
extra = {s.strip() for s in m[1].split(',')} - {'propext', 'Classical.choice', 'Quot.sound'}
if extra:
    sys.exit('unexpected axioms: '+', '.join(sorted(extra)))
PY
for mutant in "$work"/mutants/*.lean; do
  if lean "$mutant" >"$work/negative.log" 2>&1; then
    echo "accepted corrupt image: $mutant" >&2; exit 1
  fi
  if ! grep -iq 'decide.*proved that the proposition' "$work/negative.log" || ! grep -q '^is false' "$work/negative.log"; then
    cat "$work/negative.log"; echo 'mutant failed for an unexpected reason' >&2; exit 1
  fi
  echo "rejected $(basename "$mutant" .lean)"
done
echo '[bios-lean] PASS: linked image, Lean handoff, axiom audit and corrupt-image controls'
