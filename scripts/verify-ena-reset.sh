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
model=RkProofs/EnaResetTrace.lean
audit=$({ cat "$model"; printf '#print axioms EnaResetTrace.%s\n' agrees misses exhausted unavailable_stops start_failure complete matched_prefix exact_trace; } | lake env lean -DwarningAsError=true --stdin)
for theorem in agrees misses exhausted unavailable_stops start_failure; do
    grep -Fx "'EnaResetTrace.$theorem' depends on axioms: [propext]" <<<"$audit"
done
for theorem in complete matched_prefix exact_trace; do
    grep -Fx "'EnaResetTrace.$theorem' depends on axioms: [propext, Quot.sound]" <<<"$audit"
done
for change in 's/(unavailable, xs)/(matched, xs)/' 's/phase false n tail/phase false n xs/' 's/else (v, tail)/else (v, tail.tail)/' \
              's/⟨\[true, false\], r, rest⟩/⟨[true], r, rest⟩/'; do
    if out=$(sed "$change" "$model" | lake env lean --stdin 2>&1); then
        echo "ENA reset trace mutant survived: $change" >&2; exit 1
    fi
    grep -q 'unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA reset trace rejected $change"
done
model=RkProofs/EnaAuxHistory.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaAuxHistory.%s\n' history queue_transfer; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'EnaAuxHistory.history' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'EnaAuxHistory.queue_transfer' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/p\.1, p\.2/p.1, p.1/' "$model" | lake env lean --stdin 2>&1); then
    echo 'ENA duplicate TX callback survived' >&2; exit 1
fi
grep -Fq "error: 'change' tactic failed" <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'ENA queue transfer rejected duplicate TX callback'
for edit in 's/^    ⟨\[\], s.sent ++ s.held⟩/    ⟨s.held, s.sent ++ s.held⟩/' \
            's/^  else s$/  else ⟨[], s.sent⟩/' \
            's/^    ⟨\[\], s.sent ++ s.held⟩/    ⟨[], s.held ++ s.sent⟩/'; do
    if out=$(sed "$edit" "$model" | lake env lean --stdin 2>&1); then
        echo "ENA auxiliary mutation survived: $edit" >&2; exit 1
    fi
    grep -Eq 'error: (Application type mismatch|Type mismatch: After simplification)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA auxiliary history rejected $edit"
done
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

model=RkProofs/EnaRx.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaRx.history\n'; } | lean -DwarningAsError=true --stdin)
grep -Fx "'EnaRx.history' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/then id else tail/then tail else tail/' "$model" | lean --stdin 2>&1); then
    echo 'ENA occupied-tail recycle survived' >&2
    exit 1
fi
grep -Fq 'error: Tactic `decide` proved that the proposition' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'ENA RX: rejected duplicate posting after reordered completion'

model=RkProofs/EnaRequest.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaRequest.history\n#print axioms EnaRequest.stop\n'; } | lean -DwarningAsError=true --stdin)
grep -Fx "'EnaRequest.history' depends on axioms: [propext, Quot.sound]" <<<"$audit"
grep -Fx "'EnaRequest.stop' depends on axioms: [propext]" <<<"$audit"
if out=$(sed 's/else none$/else some i/' "$model" | lean --stdin 2>&1); then
    echo 'ENA request channel reopened after failure' >&2
    exit 1
fi
grep -Fq 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'ENA request: rejected reuse after failure'

model=RkProofs/EnaLlq.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaLlq.word_safe\n#print axioms EnaLlq.words_disjoint\n'; } | lean -DwarningAsError=true --stdin)
grep -Fx "'EnaLlq.word_safe' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'EnaLlq.words_disjoint' depends on axioms: [propext, Quot.sound]" <<<"$audit"
if out=$(sed 's/slot.val \* 128 +/slot.val * 120 +/' "$model" | lean --stdin 2>&1); then
    echo 'ENA LLQ overlapping stride survived' >&2
    exit 1
fi
[[ $(grep -Fc 'error: omega could not prove the goal' <<<"$out") == 2 ]] || { echo "$out" >&2; exit 1; }
echo 'ENA LLQ: rejected overlapping store stride'

model=RkProofs/EnaDoorbell.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaDoorbell.byte_ranges_disjoint\n'; } | lean -DwarningAsError=true --stdin)
grep -Fx "'EnaDoorbell.byte_ranges_disjoint' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
if out=$(sed 's/i.val < 4/i.val < 3/' "$model" | lean --stdin 2>&1); then
    echo 'ENA RX head alias survived' >&2
    exit 1
fi
grep -Fq 'error: omega could not prove the goal' <<<"$out" || { echo "$out" >&2; exit 1; }
echo 'ENA doorbells: rejected missing RX head separation'

model=RkProofs/EnaStage.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaStage.%s\n' rollback success; } | lean -DwarningAsError=true --stdin)
grep -Fx "'EnaStage.rollback' depends on axioms: [propext]" <<<"$audit"
grep -Fx "'EnaStage.success' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
for edit in 's/take done.length/take (done.length + 1)/' \
            's/take done.length/take (done.length - 1)/' \
            's/ok done, \[\]/ok done, done/'; do
    if out=$(sed "$edit" "$model" | lean --stdin 2>&1); then
        echo "ENA staging mutation survived: $edit" >&2; exit 1
    fi
    grep -Fq 'error: unsolved goals' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA staging rejected $edit"
done

lake build RkProofs.EnaStage RkProofs.EnaAuxHistory >/dev/null
model=RkProofs/EnaStageTransfer.lean
audit=$({ cat "$model"; printf '\n#print axioms EnaStageTransfer.%s_transfer\n' success failure; } | lake env lean -DwarningAsError=true --stdin)
grep -Fx "'EnaStageTransfer.success_transfer' depends on axioms: [propext, Classical.choice, Quot.sound]" <<<"$audit"
grep -Fx "'EnaStageTransfer.failure_transfer' depends on axioms: [propext]" <<<"$audit"
for edit in 's/aux ++ tail.drop n ++ paired/aux ++ paired/' \
            's/| .error _ => r.callbacks/| .error _ => aux ++ r.callbacks/'; do
    if out=$(sed "$edit" "$model" | lake env lean --stdin 2>&1); then
        echo "ENA staging transfer mutation survived: $edit" >&2; exit 1
    fi
    grep -Fq 'error: Application type mismatch' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA staging transfer rejected $edit"
done

lake build RkProofs.EnaResetTrace RkProofs.EnaRetirement >/dev/null
model=RkProofs/EnaTraceRetirement.lean
audit=$({ cat "$model"; printf '#print axioms EnaTraceRetirement.%s\n' split_iff retention; } | lake env lean -DwarningAsError=true --stdin)
for theorem in split_iff retention; do
    grep -Fx "'EnaTraceRetirement.$theorem' depends on axioms: [propext, Quot.sound]" <<<"$audit"
done
for change in 's/let keep := retained n xs (phase true n xs).2/let keep := retained n xs xs/' \
              's/¬witnessed n xs/witnessed n xs/'; do
    if out=$(sed "$change" "$model" | lake env lean --stdin 2>&1); then
        echo "ENA trace retirement mutant survived: $change" >&2; exit 1
    fi
    grep -Eq 'error: (Application type mismatch|unsolved goals)' <<<"$out" || { echo "$out" >&2; exit 1; }
    echo "ENA trace retirement rejected $change"
done
