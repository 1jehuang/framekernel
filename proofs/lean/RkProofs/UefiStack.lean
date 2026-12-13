/-! Small-step model for the straight-line release UEFI BSP stack switch.
Memory contains bytes; CALL writes the little-endian return address. This models
ordinary successful instruction execution, not faults, firmware or interrupt entry. -/
namespace UefiStack

/-- Four-level paging: the lower 39 bits identify the complete walk below
the PML4, including the byte offset. The last high slot stays reserved. -/
theorem mirror (a : Nat) (covered : a < 255 * 2^39) :
    let hi := a + 0xffff800000000000
    hi < 2^64 ∧ hi / 2^39 % 512 = a / 2^39 + 256 ∧
      hi / 2^39 % 512 < 511 ∧ hi % 2^39 = a % 2^39 := by
  dsimp
  omega

structure State where
  rsp : Nat
  rbp : Nat
  rdi : Nat
  rip : Nat
  mem : Nat → UInt8

/-- Decode only the register allocation in the certified image. The inputs
`top` and `entry` are the reaching RAX and RCX values, respectively. -/
def run : List Nat → Nat → Nat → State → Option State
  | 0x48 :: 0x89 :: 0xc4 :: rest, top, entry, s =>
    run rest top entry {s with rsp := top, rip := s.rip + 3}
  | 0x31 :: 0xed :: rest, top, entry, s =>
    run rest top entry {s with rbp := 0, rip := s.rip + 2}
  | [0xff, 0xd1, 0x0f, 0x0b], _, entry, s =>
    -- CALL RCX, followed by UD2 (not executed on entry to the callee).
    let slot := s.rsp - 8
    some {s with rsp := slot, rip := entry,
                 mem := fun a => if slot ≤ a ∧ a < slot + 8 then
                   ((s.rip + 2) / 256 ^ (a - slot)).toUInt8 else s.mem a}
  | _, _, _, _ => none

def contract (code : List Nat) (pc top entry size : Nat) : Prop :=
  ∀ s : State, s.rip = pc → ∃ t, run code top entry s = some t ∧
    t.rip = entry ∧ t.rdi = s.rdi ∧ t.rbp = 0 ∧ t.rsp % 16 = 8 ∧
    top - size ≤ t.rsp ∧ t.rsp + 8 = top ∧
    (∀ i, i < 8 → t.mem (t.rsp + i) = ((pc + 7) / 256 ^ i).toUInt8) ∧
    (∀ a, (a < t.rsp ∨ t.rsp + 8 ≤ a) → t.mem a = s.mem a)

theorem handoff (pc top entry size : Nat) (ha : top % 16 = 0)
    (hs : 8 ≤ size) (ht : size ≤ top) :
    contract [0x48,0x89,0xc4,0x31,0xed,0xff,0xd1,0x0f,0x0b] pc top entry size := by
  intro s hpc
  refine ⟨_, rfl, rfl, rfl, rfl, ?_, ?_, ?_, ?_, ?_⟩
  · change (top - 8) % 16 = 8
    omega
  · change top - size ≤ top - 8
    omega
  · change top - 8 + 8 = top
    omega
  · intro i hi
    simp [hi, hpc]
  · intro a h
    dsimp only at h ⊢
    split
    · omega
    · rfl
/-- Model each DIR64 write with arbitrary payload bytes, independent of the
pointer adjustment. Addresses are mathematical, as in `operands_slide`. -/
def patches (slide : Nat) : List (Nat × (Nat → UInt8)) → (Nat → UInt8) → Nat → UInt8
  | [], m => m
  | (slot, bytes) :: xs, m => patches slide xs (fun a =>
      if slot + slide ≤ a ∧ a < slot + slide + 8 then bytes (a - (slot + slide)) else m a)

theorem untouched (slide bound a : Nat) (xs : List (Nat × (Nat → UInt8)))
    (later : ∀ x ∈ xs, bound ≤ x.1) (before : a < bound) (m : Nat → UInt8) :
    patches slide xs m (a + slide) = m (a + slide) := by
  induction xs generalizing m with
  | nil => rfl
  | cons x xs ih =>
    have h := later x (by simp)
    rw [patches, ih (fun y hy => later y (by simp [hy]))]
    split <;> first | rfl | omega

end UefiStack

namespace UefiStack

/-- RIP-relative LEA with a signed little-endian disp32. The image checker
supplies bytes; reject target underflow/overflow rather than model wrap. -/
def lea (reg next : Nat) : List Nat → Option Nat
  | [0x48, 0x8d, m, a, b, c, d] =>
    if m = reg ∧ a < 256 ∧ b < 256 ∧ c < 256 ∧ d < 256 then
      let raw := a + 256 * b + 65536 * c + 16777216 * d
      let target : Int := (next : Int) + raw - (if d < 128 then 0 else 4294967296)
      if 0 ≤ target ∧ target < 2^64 then some target.toNat else none
    else none
  | _ => none

example : lea 5 8 [72,141,5,248,255,255,255] = some 0 := by decide
example : lea 5 7 [72,141,5,248,255,255,255] = none := by decide
example : lea 5 0 [72,141,5,255,255,255,127] = some 2147483647 := by decide

def operands (pre : List Nat) (pc top entry arg : Nat) : Prop :=
  21 ≤ pc ∧ pre.length = 21 ∧
  lea 0x05 (pc - 14) (pre.take 7) = some top ∧
  lea 0x0d (pc - 7) ((pre.drop 7).take 7) = some entry ∧
  lea 0x3d pc (pre.drop 14) = some arg
  deriving Decidable

end UefiStack

namespace UefiStack

/-- The CALL push cannot change any byte of the admitted argument window. -/
theorem preserves_argument {code pc top entry size} (h : contract code pc top entry size)
    (arg : Nat) (outside : arg + 4096 ≤ top - size ∨ top ≤ arg)
    (s : State) (atSite : s.rip = pc) (passed : s.rdi = arg) :
    ∃ t, run code top entry s = some t ∧ t.rip = entry ∧ t.rdi = arg ∧
      ∀ i, i < 4096 → t.mem (arg + i) = s.mem (arg + i) := by
  obtain ⟨t, ev, dest, keep, _, _, lo, hi, _, other⟩ := h s atSite
  exact ⟨t, ev, dest, keep.trans passed, fun i bound => other _ (by omega)⟩

end UefiStack

namespace UefiStack

/-- With unchanged instruction bytes, rebasing RIP rebases the decoded
operand by the same amount. This does not establish mapping validity. -/
theorem lea_slide {reg next target : Nat} {bytes : List Nat}
    (ok : lea reg next bytes = some target) (delta : Nat) (fits : target + delta < 2^64) :
    lea reg (next + delta) bytes = some (target + delta) := by
  unfold lea at ok ⊢
  split at ok
  · split at ok
    · dsimp only at ok
      split at ok <;> split at ok <;> try contradiction
      all_goals
        simp only [Option.some.injEq] at ok
        simp only [*, ↓reduceIte, and_self]
        rw [ite_eq_left (by omega), Option.some.injEq]; omega
    · contradiction
  · contradiction

theorem operands_slide {pre pc top entry arg} (h : operands pre pc top entry arg)
    (delta : Nat) (stack : top + delta < 2^64) (fnptr : entry + delta < 2^64)
    (info : arg + delta < 2^64) :
    operands pre (pc + delta) (top + delta) (entry + delta) (arg + delta) := by
  obtain ⟨lo, len, a, b, c⟩ := h
  refine ⟨by omega, len, ?_, ?_, lea_slide c delta info⟩
  · rw [show pc + delta - 14 = pc - 14 + delta by omega]
    exact lea_slide a delta stack
  · rw [show pc + delta - 7 = pc - 7 + delta by omega]
    exact lea_slide b delta fnptr

end UefiStack
