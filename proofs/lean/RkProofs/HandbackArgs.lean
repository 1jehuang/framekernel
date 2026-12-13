import RkProofs.SysVDisp8
import RkProofs.PairedRestore

namespace HandbackArgs
open FormLang FormLang.Backend.X64

/-- Successful aligned, nonwrapping reads of a caller-owned argument array.
    The physical projection is a parameter: the array may be on a kernel stack
    rather than in the wrapper's direct-map window. No fault or alias proof. -/
def readArg (word : Nat → Nat) (t : XSt) (op : Nat × Nat) : XSt :=
  t.set op.1 (word (t.r 7 + op.2))

def prepare (word : Nat → Nat) (t : XSt) (ops : List (Nat × Nat)) : XSt :=
  exec1 (.movR 7 0) (ops.foldl (readArg word) t)

def loads : List (Nat × Nat) := [(0,0),(6,8),(2,16),(1,24),(8,32),(9,40)]

theorem registers (word : Nat → Nat) (t : XSt) (r q : Nat) (homeAt : homeO r = some q) :
    (prepare word t loads).r q =
      if r < 6 then word (t.r 7 + 8*r) else if r = 16 then word (t.r 7) else t.r q := by
  unfold homeO at homeAt
  split at homeAt <;> cases homeAt <;> simp [prepare, loads, readArg, exec1]

/-- The bytes, not an assumed list of register destinations, select the
    loads. The following mov rdi,rax and jump are checked at link time. -/
theorem decodedRegisters (word : Nat → Nat) (t : XSt) (ops : List (Nat × Nat))
    (decoded : SysVDisp8.decode SysVDisp8.bytes = some ops)
    (r q : Nat) (homeAt : homeO r = some q) :
    (prepare word t ops).r q =
      if r < 6 then word (t.r 7 + 8*r) else if r = 16 then word (t.r 7) else t.r q := by
  have same : loads = ops := Option.some.inj (SysVDisp8.decoded.symm.trans decoded)
  rw [← same]
  exact registers word t r q homeAt

/-- Supply the register premise of PairedRestore.Input from array reads.
    The scratch homes are initial ISA state, not additional ABI arguments. -/
theorem inputRegs (word : Nat → Nat) (t : XSt) (ops : List (Nat × Nat))
    (decoded : SysVDisp8.decode SysVDisp8.bytes = some ops) (s : Isa.MSt)
    (array : ∀ i, i < 6 → word (t.r 7 + 8*i) = s.regs i)
    (scratch : ∀ i q, homeO i = some q → 6 ≤ i →
      (if i = 16 then word (t.r 7) else t.r q) = s.regs i) :
    ∀ r q, homeO r = some q → (prepare word t ops).r q = s.regs r := by
  intro r q homeAt
  rw [decodedRegisters word t ops decoded r q homeAt]
  split
  · exact array _ (by assumption)
  · exact scratch _ _ homeAt (by omega)
end HandbackArgs
