import RkProofs.BiosImage

/-! Decode the GDT image and adjacent six-byte legacy GDTR operand. Out-of-range
reads fail rather than fabricating zero bytes. This certifies descriptor contents,
not accessibility of the relocated memory or the behavior of hardware. -/
namespace BiosGdt
open BiosImage

/-- Read exactly `width` bytes, low byte first. -/
def le (bs : List Nat) (atByte : Nat) : Nat → Option Nat
  | 0 => some 0
  | n+1 => do
    let b ← bs[atByte]?
    let hi ← le bs (atByte+1) n
    pure (b+256*hi)

structure Pointer where
  limit : Nat
  base : Nat
  deriving DecidableEq

def pointer (bs : List Nat) (atByte : Nat) : Option Pointer := do
  return ⟨← le bs atByte 2, ← le bs (atByte+2) 4⟩

structure Desc where
  raw : Nat
  deriving DecidableEq

/-- Restrict to GDT selectors; reject an eight-byte slot crossing the GDTR limit. -/
def descriptor (bs : List Nat) (limit sel : Nat) : Option Desc := do
  guard (sel / 4 % 2 = 0)
  let off := sel / 8 * 8
  guard (off + 7 ≤ limit)
  return ⟨← le bs off 8⟩

def Desc.field (d : Desc) (bit width : Nat) := d.raw / 2^bit % 2^width

def ring0Segment (d : Desc) : Prop :=
  d.field 47 1 = 1 ∧ d.field 45 2 = 0 ∧ d.field 44 1 = 1

def longCode (d : Desc) : Prop := ring0Segment d ∧
  d.field 43 1 = 1 ∧ d.field 42 1 = 0 ∧ d.field 41 1 = 1 ∧
  d.field 53 1 = 1 ∧ d.field 54 1 = 0

def writableData (d : Desc) : Prop := ring0Segment d ∧
  d.field 43 1 = 0 ∧ d.field 42 1 = 0 ∧ d.field 41 1 = 1

def Valid (l : Layout) : Prop :=
  let bs := descriptors l
  l.gdtr = l.gdt + 24 ∧ pointer bs 24 = some ⟨23,l.gdt⟩ ∧
    descriptor bs 23 0 = some ⟨0⟩ ∧
    (∃ d, descriptor bs 23 8 = some d ∧ longCode d) ∧
    (∃ d, descriptor bs 23 16 = some d ∧ writableData d)

theorem valid (l : Layout) (ok : layoutOK l) : Valid l := by
  simp only [layoutOK, Bool.and_eq_true, decide_eq_true_eq] at ok
  refine ⟨by omega, ?_, rfl, ⟨⟨0x00af9a000000ffff⟩, rfl, ?_⟩,
    ⟨⟨0x00cf92000000ffff⟩, rfl, ?_⟩⟩
  · change some (Pointer.mk 23 (l.gdt % 256 + 256 * (l.gdt / 256 % 256 +
      256 * (l.gdt / 65536 % 256 + 256 * (l.gdt / 16777216 % 256))))) = _
    congr 2 <;> omega
  · unfold longCode ring0Segment Desc.field
    decide
  · unfold writableData ring0Segment Desc.field
    decide

end BiosGdt
