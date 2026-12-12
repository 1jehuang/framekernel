import Std

/-! Model of the seed loop in `SandboxRng::reset_output` (kernel/src/rng.rs).
The list supplies potential sequential FnMut results, not eagerly performed calls.
We assume one terminating draw per visited chunk, Rust `?` short circuiting,
and exact copies into successive disjoint eight-byte chunks. `to_le_bytes`
is modeled by extracting base-256 digits, least significant first. No Rust
refinement, entropy quality, independence, zeroization or DRBG claim. -/
namespace SeedAssembly

def littleEndian (w : UInt64) : List UInt8 :=
  (List.range 8).map fun i => UInt8.ofNat (w.toNat / 256 ^ i % 256)

example : littleEndian 0x0706050403020100 = [0, 1, 2, 3, 4, 5, 6, 7] := by decide

/-- Number of draws consumed (including a failed draw), and seed if available. -/
def assemble : List (Option UInt64) → Nat × Option (List UInt8)
  | [] => (0, some [])
  | none :: _ => (1, none)
  | some w :: rest =>
    let (calls, seed) := assemble rest
    (calls + 1, seed.map (littleEndian w ++ ·))

theorem complete (ws : List UInt64) :
    assemble (ws.map some) = (ws.length, some (ws.flatMap littleEndian)) ∧
    (ws.flatMap littleEndian).length = ws.length * 8 := by
  induction ws with
  | nil => simp [assemble]
  | cons w ws ih =>
    simp [assemble, ih.1, ih.2, show (littleEndian w).length = 8 by simp [littleEndian],
      Nat.add_mul, Nat.add_comm]

/-- Even the call count is independent of every potential result after failure. -/
theorem first_absent (prior : List UInt64) (later : List (Option UInt64)) :
    assemble (prior.map some ++ none :: later) = (prior.length + 1, none) := by
  induction prior with
  | nil => rfl
  | cons w ws ih => simp [assemble, ih]

theorem histories (xs : List (Option UInt64)) :
    (∃ ws : List UInt64, xs = ws.map some) ∨
    (∃ (prior : List UInt64) (later : List (Option UInt64)),
      xs = prior.map some ++ none :: later) := by
  induction xs with
  | nil => exact .inl ⟨[], rfl⟩
  | cons x xs ih =>
    cases x with
    | none => exact .inr ⟨[], xs, rfl⟩
    | some w =>
      rcases ih with ⟨ws, rfl⟩ | ⟨prior, later, rfl⟩
      · exact .inl ⟨w :: ws, rfl⟩
      · exact .inr ⟨w :: prior, later, rfl⟩

theorem six_draws (xs : List (Option UInt64)) (six : xs.length = 6) (bytes : List UInt8) :
    (assemble xs).2 = some bytes ↔
      ∃ ws : List UInt64, xs = ws.map some ∧ ws.length = 6 ∧ (assemble xs).1 = 6 ∧
        bytes = ws.flatMap littleEndian ∧ bytes.length = 48 := by
  constructor
  · intro h
    rcases histories xs with ⟨ws, rfl⟩ | ⟨prior, later, rfl⟩
    · simp only [List.length_map] at six
      rw [(complete ws).1] at h
      cases h
      exact ⟨ws, rfl, six, by rw [(complete ws).1, six], rfl, by rw [(complete ws).2, six]⟩
    · rw [first_absent] at h
      contradiction
  · rintro ⟨ws, rfl, _, _, rfl, _⟩
    rw [(complete ws).1]

end SeedAssembly
