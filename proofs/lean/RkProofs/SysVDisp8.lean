namespace SysVDisp8

def bytes : List Nat :=
  [0x48, 0x8b, 0x07,
   0x48, 0x8b, 0x77, 0x08,
   0x48, 0x8b, 0x57, 0x10,
   0x48, 0x8b, 0x4f, 0x18,
   0x4c, 0x8b, 0x47, 0x20,
   0x4c, 0x8b, 0x4f, 0x28]

/-- Decode a complete stream of MOV r64, [rdi + offset] loads into
    (destination, offset) pairs. Only REX.W with optional REX.R and
    absent or nonnegative signed-byte displacements are accepted. -/
def decode (bs : List Nat) : Option (List (Nat × Nat)) :=
  match bs with
  | [] => some []
  | rex :: 0x8b :: m :: rest =>
    if (rex == 0x48 || rex == 0x4c) && m % 8 == 7 then
      let dst := m / 8 % 8 + (if rex == 0x4c then 8 else 0)
      match m / 64, rest with
      | 0, remaining => (decode remaining).map ((dst, 0) :: ·)
      | 1, d :: tail =>
        if d < 128 then (decode tail).map ((dst, d) :: ·) else none
      | _, _ => none
    else none
  | _ => none

theorem decoded : decode bytes = some [(0, 0), (6, 8), (2, 16), (1, 24), (8, 32), (9, 40)] :=
  by decide

end SysVDisp8
