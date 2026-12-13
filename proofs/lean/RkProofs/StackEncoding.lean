import RkProofs.StackFlush

open FormLang.X86

namespace StackAlias

theorem encoding (l : Leaf) (d : Bool) (w : l.w = true) (u : l.u = false)
    (aligned : l.frame % 4096 = 0) (bound : l.frame < 2^52) :
    fr (enc l d) = l.frame ∧ wBit (enc l d) = true ∧
    uBit (enc l d) = false ∧ dBit (enc l d) = d := by
  let hi := l.pk % 16 * 128 + (if l.nx then 2048 else 0)
  have repr : enc l d = l.frame + 2 + (if d then 64 else 0) + 2^52 * hi := by
    simp [enc, w, u, Nat.mod_eq_of_lt bound, hi, Nat.mul_add, Nat.mul_left_comm,
      Nat.add_assoc] <;> split <;> omega
  rw [repr]
  cases d <;> simp [fr, nextBase, wBit, uBit, dBit, Nat.add_mul_mod_self_left] <;>
    refine ⟨?_, ?_, ?_, ?_⟩ <;> omega

end StackAlias
