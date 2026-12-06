import Std

/-! Contract of the x86-64 `__vdso_time` suffix starting at the return from
`read_ns`. RAX contains nanoseconds, RDI contains the original user pointer.
Models normal retirement (valid stack/return address, and a writable 8-byte
object if non-null). Does not verify the clock source, faults or speculation.
`store` records a single 64-bit write. Unsupported instructions fail closed. -/
namespace VdsoTime

structure State where
  ax : Nat
  dx : Nat
  cx : Nat
  ptr : Nat
  zf : Bool
  store : Option (Nat × Nat)

/-- Interpreter restricted to the observed encodings. 32-bit register writes
zero-extend. The JE displacement is relative to the following instruction. -/
def run : Nat → List UInt8 → State → Option State
  | 0, _, _ => none
  | k+1, bs, s =>
    if bs == [0xc3] then some s
    else if bs.take 2 == [0x31,0xd2] then run k (bs.drop 2) {s with dx := 0, zf := true}
    else if bs.take 5 == [0xb9,0,0xca,0x9a,0x3b] then
      run k (bs.drop 5) {s with cx := 0x3b9aca00}
    else if bs.take 3 == [0x48,0xf7,0xf1] then
      let dividend := s.dx * 2^64 + s.ax
      if s.cx = 0 ∨ dividend / s.cx ≥ 2^64 then none else
        run k (bs.drop 3) {s with ax := dividend / s.cx, dx := dividend % s.cx}
    else if bs.take 3 == [0x48,0x85,0xff] then run k (bs.drop 3) {s with zf := s.ptr == 0}
    else if bs.take 2 == [0x74,3] then run k (bs.drop (if s.zf then 5 else 2)) s
    else if bs.take 3 == [0x48,0x89,7] then
      run k (bs.drop 3) {s with store := some (s.ptr, s.ax)}
    else none

def suffix : List UInt8 := [0x31,0xd2,0xb9,0,0xca,0x9a,0x3b,0x48,0xf7,0xf1,
  0x48,0x85,0xff,0x74,3,0x48,0x89,7,0xc3]

def contract (code : List UInt8) := ∀ (s : State), s.ax < 2^64 → s.store = none →
  ∃ out, run 8 code s = some out ∧ out.ax = s.ax / 1000000000 ∧
    out.store = (if s.ptr = 0 then none else some (s.ptr, out.ax))

theorem time_correct : contract suffix := by
  intro s bound empty
  have fits : s.ax / 1000000000 < 2^64 := Nat.lt_of_le_of_lt (Nat.div_le_self ..) bound
  by_cases p : s.ptr = 0 <;> simp (config := { decide := true }) [suffix, run, Nat.not_le_of_lt fits, p, empty, List.drop, List.take]

end VdsoTime
