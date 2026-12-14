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

theorem matched_prefix (w : Bool) (n : Nat) (xs tail : Reads)
    (h : phase w n xs = (matched, tail)) :
    ∃ k < n, xs = List.replicate k (some (!w)) ++ some w :: tail := by
  induction n generalizing xs with
  | zero => simp [phase] at h
  | succ n ih =>
    cases xs with
    | nil => simp [phase] at h
    | cons x xs =>
      cases x with
      | none => simp [phase] at h
      | some b =>
        by_cases same : b = w
        · simp [phase, same] at h
          exact ⟨0, Nat.zero_lt_succ _, by simp [same, h]⟩
        · simp [phase, same] at h
          obtain ⟨k, hk, rfl⟩ := ih xs h
          have miss : b = !w := by cases b <;> cases w <;> simp_all
          exact ⟨k + 1, Nat.succ_lt_succ hk, by simp [List.replicate_succ, miss]⟩

theorem exact_trace (n : Nat) (xs rest : Reads) :
    reset n xs = ⟨[true, false], matched, rest⟩ ↔
      ∃ a < n, ∃ b < n, xs = List.replicate a (some false) ++ [some true] ++
        List.replicate b (some true) ++ [some false] ++ rest := by
  constructor
  · intro h
    generalize first : phase true n xs = p
    obtain ⟨v, mid⟩ := p
    by_cases ok : v = matched
    · subst v
      obtain ⟨a, ha, pre⟩ := matched_prefix true n xs mid first
      have second : phase false n mid = (matched, rest) := by
        cases e : phase false n mid with
        | mk r ys => simp [reset, first, e] at h; simp [h]
      obtain ⟨b, hb, post⟩ := matched_prefix false n mid rest second
      exact ⟨a, ha, b, hb, by simp [pre, post]⟩
    · simp [reset, first, ok] at h
  · rintro ⟨a, ha, b, hb, rfl⟩
    exact complete a b n ha hb rest
end EnaResetTrace
