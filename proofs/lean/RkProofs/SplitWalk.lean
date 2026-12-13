import FormLang.X86

namespace SplitWalk
open FormLang.X86

abbrev Mem := Nat → Nat
abbrev Edit := Nat → Mem → Mem

/-- A competing writer may transform memory before each slot observation.
One observation and its accessed-bit update are indivisible. Terminal
cases reuse Form's leaf arithmetic, including both huge-page sizes. -/
def interleave (edit : Edit) (va : Nat) : Nat → Nat → Bool → Bool → Bool → Mem →
    Option Leaf × Nat × Mem
  | 0, b, w, u, x, m => walkL va 0 b w u x (edit 0 m)
  | n+1, b, w, u, x, m =>
    let t := edit (n+1) m
    let a := b + idx va (n+1)
    let e := t a
    if present e = true ∧ ¬ ((n+1 = 1 ∨ n+1 = 2) ∧ psBit e) then
      let r := interleave edit va n (nextBase e) (w && wBit e) (u && uBit e)
        (x || xdBit e) (upd t a (setA e))
      (r.1, r.2.1 + 1, r.2.2)
    else walkL va (n+1) b w u x t

/-- Only compare the slots actually traversed. The reference starts with
one fixed image, threaded through the walk's own accessed-bit writes. -/
def agrees (edit : Edit) (va : Nat) : Nat → Nat → Mem → Mem → Prop
  | n, b, m, ref =>
    let t := edit n m
    let a := b + idx va n
    let e := t a
    e = ref a ∧ match n with
    | 0 => True
    | k+1 => present e = true ∧ ¬ ((k+1 = 1 ∨ k+1 = 2) ∧ psBit e) →
        agrees edit va k (nextBase e) (upd t a (setA e)) (upd ref a (setA e))

theorem consistent (edit : Edit) (va n b : Nat) (w u x : Bool) (m ref : Mem)
    (h : agrees edit va n b m ref) :
    let p := interleave edit va n b w u x m
    let q := walkL va n b w u x ref
    p.1 = q.1 ∧ p.2.1 = q.2.1 := by
  induction n generalizing b w u x m ref with
  | zero =>
    rw [agrees] at h
    simp only [interleave, walkL, h.1]
    split <;> simp
  | succ n ih =>
    rw [agrees] at h
    obtain ⟨eq, tail⟩ := h
    simp only [interleave, walkL.eq_1 va (n+1)]
    split
    · next cond =>
      let e := edit (n+1) m (b + idx va (n+1))
      obtain ⟨leaf,loads⟩ := ih _ (w && wBit e) (u && uBit e) (x || xdBit e) _ _ (tail cond)
      simp only [← eq, cond.1, ite_true, ite_eq_right cond.2]
      exact ⟨leaf, congrArg (· + 1) loads⟩
    · next stop =>
      simp only [← eq]
      split
      · next p =>
        split
        · exact ⟨rfl,rfl⟩
        · exact False.elim (stop ⟨p, by assumption⟩)
      · simp
end SplitWalk
