import RkProofs.FormHandback
import RkProofs.RootDrain

namespace RootDrain
open FormLang.Experiments.LeaseHandback

/-- Under the counter assumptions of RootDrain and faithful epoch samples,
no sequence of intervening adoptions can resurrect an older handback. -/
theorem delayed (s : FormLang.Isa.MSt) (n : Nat) (events : List Bool)
    (issued : issue n = some (s.regs 1))
    (later : issue (events.foldl advance (advance n true)) = some (s.regs 0)) :
    result s = 0 := by
  apply stale_excluded
  have h := monotone (advance n true) events
  unfold issue at issued later
  split at issued <;> simp_all only [Option.some.injEq, reduceCtorEq]
  split at later <;> simp_all only [Option.some.injEq, reduceCtorEq]
  simp [advance, *] at h
  omega
end RootDrain

namespace RootDrain
open FormLang.Experiments.LeaseHandback

/-- Two occupied-slot verdicts sampled under SCHED. The serial counter follows
`issue` independently of root adoption. Even a matching lifetime and identical
PID/TID cannot compensate for a delayed assignment. Assumes faithful samples
and a single linearized, non-resetting assignment counter within the boot. -/
def paired (root assignment : FormLang.Isa.MSt) : Bool :=
  decide (result root = 1) && decide (result assignment = 1)

theorem reassigned (root assignment : FormLang.Isa.MSt) (n : Nat) (events : List Bool)
    (issued : issue n = some (assignment.regs 1))
    (later : issue (events.foldl advance (advance n true)) = some (assignment.regs 0)) :
    paired root assignment = false := by
  simp [paired, delayed assignment n events issued later]
end RootDrain
