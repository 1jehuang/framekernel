#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../proofs/lean"
export PATH="$PATH:$HOME/.elan/bin"
model=RkProofs/EnaReset.lean
lean -DwarningAsError=true "$model"
if out=$(sed 's/poll true n start && poll false n finish/poll true n start || poll false n finish/' "$model" | lean --stdin 2>&1); then
    echo 'one-phase acknowledgement survived' >&2
    exit 1
fi
grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Lean rejected one-phase reset acknowledgement'
if out=$(sed 's/_ + 1, none :: _ => false/n + 1, none :: bs => pollRaw want n bs/' "$model" | lean --stdin 2>&1); then
    echo 'poll skipped unavailable status' >&2
    exit 1
fi
grep -q 'case succ.cons.none' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Lean rejected continuing past unavailable status'

# Model the same sticky CAS pinned by the production wiring checker.
python3 ../../scripts/verify-ena-retire.py --selftest
lake build FormLang.Sys.Tso >/dev/null
model=RkProofs/EnaAdmission.lean
audit=$({ cat "$model"; echo '#print axioms EnaAdmission.exact'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'EnaAdmission.exact' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/r u = 1/r u = 0/' "$model" | lake env lean --stdin 2>&1); then
    echo 'ENA boot claim left clear' >&2
    exit 1
fi
grep -q 'case inl' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'Form TSO rejected ENA admission that leaves the boot claim clear'

lake build RkProofs.EnaReset RkProofs.EnaAdmission >/dev/null
model=RkProofs/EnaRetirement.lean
audit=$({ cat "$model"; echo '#print axioms EnaRetirement.batch'; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'EnaRetirement.batch' depends on axioms: [propext, Quot.sound]" <<<"$audit"
for edit in 's/else pages$/else []/' 's/!revoked a/!revoked 0/' 's/pinned a \&\&/false \&\&/'; do
    if out=$(sed "$edit" "$model" | lake env lean --stdin 2>&1); then
        echo "ENA retained-page mutation survived: $edit" >&2
        exit 1
    fi
    grep -q 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA retirement rejected $edit"
done
