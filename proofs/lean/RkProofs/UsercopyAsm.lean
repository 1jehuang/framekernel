import Std

/-! Successful byte iterations of DF=0 `rep movsb` in ordinary, stable,
non-aliasing RAM. Addresses are natural offsets in non-wrapping spans.
A precise fault before the next store leaves the completed prefix; this
is not atomic usercopy, nor a theorem about fault classification or MMIO. -/
namespace UsercopyAsm
abbrev Mem := Nat → UInt8

def steps (m : Mem) (src dst : Nat) : Nat → Mem
  | 0 => m
  | k+1 => let old := steps m src dst k
           fun a => if a = dst+k then old (src+k) else old a

theorem copyPrefix (m : Mem) (src dst n : Nat)
    (disjoint : src+n ≤ dst ∨ dst+n ≤ src) (k : Nat) (hk : k ≤ n) (a : Nat) :
    steps m src dst k a = if dst ≤ a ∧ a < dst+k then m (src+(a-dst)) else m a := by
  induction k generalizing a with
  | zero => rw [steps, ite_eq_right (by omega)]
  | succ k ih =>
    have h : k ≤ n := by omega
    simp only [steps]
    by_cases eq : a = dst+k
    · subst a
      rw [ite_eq_left rfl, ih h, ite_eq_right (by omega), ite_eq_left (by omega)]
      congr 2 <;> omega
    · rw [ite_eq_right eq, ih h]
      by_cases inside : dst ≤ a ∧ a < dst+k
      · rw [ite_eq_left inside, ite_eq_left (by omega)]
      · rw [ite_eq_right inside, ite_eq_right (by omega)]

/-- A restart with RSI/RDI advanced by the completed count and RCX set
    to the remaining count has exactly the uninterrupted memory effect.
    This does not assume non-overlap, but memory must not change between
    the two runs and the hardware must supply the stated register values. -/
theorem restart (m : Mem) (src dst done left : Nat) :
    steps (steps m src dst done) (src+done) (dst+done) left =
      steps m src dst (done+left) := by
  induction left with
  | zero => rfl
  | succ k ih =>
    change steps (steps m src dst done) (src+done) (dst+done) (k+1) =
      steps m src dst ((done+k)+1)
    simp only [steps, ih, Nat.add_assoc]

/-- Restricted byte decoder for the two audited naked sites, not a general
x86 decoder. Both tails clear EAX and return on the non-fault path. -/
def decode (code : List UInt8) : Option (Mem → Nat → Nat → Nat → Mem) :=
  match code with
  | [0xf3, 0xa4, 0x31, 0xc0, 0xc3]
  | [0xf3, 0xa4, 0xb8, 0, 0, 0, 0, 0xc3] => some steps
  | _ => none

/-- Execute the success epilogue after a completed REP. RET pops the intact
CALL frame. A 32-bit EAX write zero-extends to RAX in long mode. Model the
immediate rather than treating the expected return value as an opcode. -/
def successReturn (code : List UInt8) (rax : UInt64) (stack : List UInt64) :
    Option (UInt64 × UInt64 × List UInt64) :=
  match code, stack with
  | [0xf3, 0xa4, 0x31, 0xc0, 0xc3], pc :: rest =>
    some ((rax.toUInt32 ^^^ rax.toUInt32).toUInt64, pc, rest)
  | [0xf3, 0xa4, 0xb8, a, b, c, d, 0xc3], pc :: rest =>
    some (UInt64.ofNat (a.toNat + 256*b.toNat + 65536*c.toNat + 16777216*d.toNat), pc, rest)
  | _, _ => none

/-- Restricted MOV r64, sign-extended imm32 and near RET interpreter.
The stack head is the intact, readable kernel CALL return address, not
user memory. This does not establish exception dispatch or stack validity. -/
def faultReturn (bytes : List UInt8) (stack : List UInt64) :
    Option (UInt64 × UInt64 × List UInt64) :=
  match bytes, stack with
  | [0x48, 0xc7, 0xc0, a, b, c, d, 0xc3], pc :: rest =>
    let imm := a.toNat + 256*b.toNat + 65536*c.toNat + 16777216*d.toNat
    let extended := if d.toNat < 128 then imm else 2^64 - 2^32 + imm
    some (UInt64.ofNat extended, pc, rest)
  | _, _ => none

end UsercopyAsm
#print axioms UsercopyAsm.copyPrefix
