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
