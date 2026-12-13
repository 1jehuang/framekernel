import RkProofs.FormHandback
import FormLang.Backend.X64Enc

namespace FormLang.Experiments.LeaseHandback
open FormLang.Sys FormLang.Isa FormLang.Backend.X64

/-- Subtract the saturated difference of two registers from the bit in RAX. -/
private def clearBy (a b : Nat) : List XInstr :=
  [.movR T a, .zero U, .subR T b, .cmovb T U, .movR 10 T,
   .movR T 0, .zero U, .subR T 10, .cmovb T U, .movR 0 T]

def body : List XInstr :=
  [.push 3, .push 5, .push 12, .push 13, .push 14, .push 15, .movI 15 0, .movI 0 1] ++
  clearBy 0 6 ++ clearBy 7 6 ++ clearBy 6 7 ++ clearBy 2 1 ++ clearBy 1 2 ++
  clearBy 8 9 ++ clearBy 9 8 ++ [.pop 15, .pop 14, .pop 13, .pop 12, .pop 5, .pop 3, .ret]

theorem lowered : fnCode (compile (gen program)) 0 = .ok body := rfl

private def straight : XInstr → Bool
  | .jz _ | .jmp _ => false
  | _ => true

private theorem unchanged (k : Nat) (hk : k < body.length) (r : Int) :
    withRel r body[k] = body[k] := by
  have all : body.all straight = true := by decide +kernel
  have h := List.all_eq_true.mp all _ (List.getElem_mem hk)
  generalize body[k] = i at h ⊢
  cases i <;> first | rfl | contradiction

/-- No branch relocations: the emitted bytes decode directly to the wrapper. -/
theorem decoded : ∃ bytes : ByteArray, native = .ok bytes ∧
    bytes.size = bpos body body.length ∧ ∀ k (hk : k < body.length),
      dec ((bytes.data.toList.map UInt8.toNat).drop (bpos body k)) =
        some (body[k], blen body[k]) := by
  have ok := encodable
  unfold emitted at ok
  cases h : native with
  | error e => simp [h] at ok
  | ok bytes =>
    refine ⟨bytes, rfl, ?_⟩
    unfold native at h
    rw [lowered] at h
    simp only [bind, Except.bind] at h
    obtain ⟨L, enc, rfl⟩ := encodeAll_ok (P := body) h
    obtain ⟨len, instr⟩ := object_decodes lowered enc
    constructor
    · simpa [ByteArray.size] using len
    · intro k hk
      simpa only [List.toList_toArray, unchanged k hk] using (instr k hk).1

end FormLang.Experiments.LeaseHandback
