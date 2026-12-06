/-! Small-step model for the straight-line release UEFI BSP stack switch.
Memory contains bytes; CALL writes the little-endian return address. This models
ordinary successful instruction execution, not faults, firmware or interrupt entry. -/
namespace UefiStack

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
end UefiStack
