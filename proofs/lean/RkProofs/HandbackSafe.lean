import RkProofs.FormHandback
import FormLang.Backend.X64Proof

namespace FormLang.Experiments.LeaseHandback
open FormLang.Sys FormLang.Isa FormLang.Backend.X64

private def allowed : Instr → Bool
  | .basic (.li _ 1) | .basic (.sub _ _ _) => true
  | _ => false

private theorem liftSteps {C : List Instr} (E : Env) (ok : C.all allowed = true)
    {pc s pc' t c} (path : Steps C pc s pc' t c) : ∃ n, SRun C E pc s pc' t c n := by
  induction path with
  | refl => exact ⟨0, .refl⟩
  | @step pc s i _ _ _ _ _ _ hf he _ ih =>
    obtain ⟨n, run⟩ := ih
    refine ⟨_, .step hf he ?_ run⟩
    unfold fetch at hf
    split at hf
    · have h := List.all_eq_true.mp ok i (List.mem_of_getElem? hf)
      unfold allowed at h
      split at h <;> simp_all only [Safe, Bool.false_eq_true]
    · contradiction

/-- The leaf uses only li 1 and saturating sub, both safe in every state. -/
theorem safe (E : Env) (s : MSt) :
    ∃ n, SRun (compile (gen program)) E 0 s (compile (gen program)).length
      (srun (gen program) s) (costOf program) n :=
  liftSteps E rfl (executes s)

end FormLang.Experiments.LeaseHandback
