import RkProofs.RustSidedoorGen

/-! `check_iff`: the side-door capability check *as extracted* from
`crates/kernel/src/sidedoor.rs` (`Kernel::check`, generated into
`RustSidedoorGen.lean`) is exactly "not revoked, same tenant, rights superset".
Mutants in scripts/verify-pt-cross-lean.sh drop each conjunct and must break it. -/

namespace RkProofs.RustCheckSpec

/-! ## The side-door capability check (extracted `sidedoor.rs::Kernel::check`) -/

open FormLang.RustGen in
/-- `check` passes exactly for an unrevoked capability of `owner` holding every
requested right. Any change to the Rust condition breaks this equation. -/
theorem check_iff (k : KernelSt) (cap : SideCap) (owner right : Nat) :
    check k cap owner right = true ↔
      k.revoked_below ≤ cap.mint_no ∧ cap.tenant = owner ∧ cap.rights &&& right = right := by
  simp only [check, Bool.not_eq_true', Bool.or_eq_false_iff, decide_eq_false_iff_not,
    bne_eq_false_iff_eq, Nat.not_lt, and_assoc]

end RkProofs.RustCheckSpec
