import FormLang.Sys.Tso

/- Same-AP publication to merge_with. Project onto one word at a time
(ASSIGN, EPOCH, TID or PID). Assumes aligned WB words, faithful lowering,
no second assignment or competing writer to this CPU's word before sampling.
Not a proof of those exclusions or of remote reclaimer synchronization. -/
namespace LeaseTso
open FormLang.Sys.Tso FormLang.Isa
abbrev Buf := List (Nat × Nat)
abbrev Mem := Nat → Nat

private theorem forward (b : Buf) (x : Nat) (u v : Option Nat) (a d : Nat)
    (h : u.getD a = v.getD d) :
    (b.foldl (fun acc w => if w.1 = x then some w.2 else acc) u).getD a =
    (b.foldl (fun acc w => if w.1 = x then some w.2 else acc) v).getD d := by
  induction b generalizing u v with
  | nil => exact h
  | cons w b ih =>
    simp only [List.foldl_cons]
    apply ih
    split <;> simp_all

/-- Idle TStep projects precisely a FIFO flush. Other local stores may
queue and other cores may modify all memory except the sampled word. -/
inductive Window (x : Nat) : Buf → Mem → Buf → Mem → Prop where
  | done (b m) : Window x b m b m
  | drain {b m c n f k r} : TStep ⟨[], r, b⟩ m ⟨[], r, c⟩ n →
      Window x c n f k → Window x b m f k
  | store {b m f k y v} : y ≠ x → Window x (b ++ [(y,v)]) m f k → Window x b m f k
  | peer {b m n f k} : m x = n x → Window x b n f k → Window x b m f k

theorem stable {x b m f k} (h : Window x b m f k) : readB f k x = readB b m x := by
  induction h with
  | done => rfl
  | drain step _ ih =>
    rw [ih]
    cases step with
    | flush =>
      simp only [readB, List.foldl_cons]
      apply forward
      simp [upd, eq_comm]
      split <;> rfl
  | store neq _ ih => rw [ih]; simp [readB, List.foldl_append, neq]
  | peer same _ ih => rw [ih]; simp [readB, same]

/-- A same-core load uses the published value even with a stale prior
buffer, arbitrary finite flushes, and unrelated local and remote writes. -/
theorem sample {r r' : Mem} {ra rs : Nat} {b c f : Buf} {m n k : Mem}
    (st : exec1 (.basic (.st ra rs)) r b m = some (r', c, n))
    (w : Window (r ra) c n f k) : readB f k (r ra) = r rs := by
  rw [stable w]
  simp only [exec1, Option.some.injEq, Prod.mk.injEq] at st
  rcases st with ⟨_, rfl, rfl⟩
  simp [readB, List.foldl_append]
end LeaseTso
