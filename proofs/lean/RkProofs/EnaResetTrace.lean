import RkProofs.EnaReset

/-! A single ordered stream of reads, with the boundary determined by
consumption rather than supplied by the caller. The trace is an observation
model, not evidence that a device obeys the writes. -/
namespace EnaResetTrace
abbrev Reads := List (Option Bool)
inductive Verdict | timeout | unavailable | matched deriving DecidableEq
open Verdict

def phase (want : Bool) : Nat → Reads → Verdict × Reads
  | 0, xs => (timeout, xs)
  | _ + 1, [] => (timeout, [])
  | _ + 1, none :: xs => (unavailable, xs)
  | n + 1, some b :: xs => if b == want then (matched, xs) else phase want n xs

theorem agrees (want : Bool) (n : Nat) (xs : Reads) :
    (phase want n xs).1 = matched ↔ EnaReset.pollRaw want n xs = true := by
  induction n generalizing xs with
  | zero => simp [phase, EnaReset.pollRaw]
  | succ n ih =>
    cases xs with
    | nil => simp [phase, EnaReset.pollRaw]
    | cons x xs => cases x <;> simp [phase, EnaReset.pollRaw] <;> split <;> simp_all

-- Any number of consecutive valid misses; the next read must terminate
-- the phase if it is unavailable or matches and fuel remains.
theorem misses (want : Bool) (k n : Nat) (xs : Reads) :
    phase want (k + n) (List.replicate k (some (!want)) ++ xs) = phase want n xs := by
  induction k with
  | zero => simp
  | succ k ih => simp [List.replicate_succ, Nat.succ_add, phase, ih]

theorem exhausted (w : Bool) (n : Nat) (xs : Reads) :
    phase w n (List.replicate n (some (!w)) ++ xs) = (timeout, xs) := by
  exact misses w n 0 xs

theorem unavailable_stops (w : Bool) (k n : Nat) (xs : Reads) :
    phase w (k + (n + 1)) (List.replicate k (some (!w)) ++ none :: xs) =
      (unavailable, xs) := by
  rw [misses]
  rfl

structure Receipt where
  writes : List Bool
  result : Verdict
  rest : Reads

def reset (n : Nat) (xs : Reads) : Receipt :=
  let (v, tail) := phase true n xs
  let (r, rest) := if v = matched then phase false n tail else (v, tail)
  ⟨[true, false], r, rest⟩

theorem start_failure (n : Nat) (xs : Reads) (v : Verdict) (tail : Reads)
    (h : phase true n xs = (v, tail)) (bad : v ≠ matched) :
    reset n xs = ⟨[true, false], v, tail⟩ := by
  simp [reset, h, bad]

theorem complete (a b n : Nat) (ha : a < n) (hb : b < n) (xs : Reads) :
    reset n (List.replicate a (some false) ++ [some true] ++
      List.replicate b (some true) ++ [some false] ++ xs) = ⟨[true, false], matched, xs⟩ := by
  have hit (w : Bool) (k : Nat) (hk : k < n) (ys : Reads) :
      phase w n (List.replicate k (some (!w)) ++ some w :: ys) = (matched, ys) := by
    rw [show n = k + (n - k - 1 + 1) by omega, misses]
    simp [phase]
  have first := hit true a ha
  have second := hit false b hb
  simp only [Bool.not_true, Bool.not_false] at first second
  simp [reset, first, second]
end EnaResetTrace
