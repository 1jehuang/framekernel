import Std

/- Manual model of live-worker-host.py after framing and exact field checks.
   A reply is represented by its ID and payload. No claim about transport,
   worker execution order, or the origin of the returned bytes. -/
namespace WorkerBatch
abbrev Reply := Nat × String

def accepts (pending : List Reply) : List Reply → Prop
  | [] => pending = []
  | r :: rs => r ∈ pending ∧ accepts (pending.erase r) rs

theorem exact {pending replies : List Reply} (h : accepts pending replies) :
    pending.Perm replies := by
  induction replies generalizing pending with
  | nil => simp [accepts] at h; subst pending; exact .nil
  | cons r rs ih =>
    rw [accepts] at h
    exact (List.perm_cons_erase h.1).trans (.cons r (ih h.2))

theorem once {pending replies : List Reply} (ids : (pending.map Prod.fst).Nodup)
    (h : accepts pending replies) : (replies.map Prod.fst).Nodup ∧ replies.length = pending.length := by
  have p := exact h
  exact ⟨(p.map Prod.fst).nodup_iff.mp ids, p.length_eq.symm⟩
-- Distinct request classes. Cancel targets the existing hook, not a new RPC.
theorem namespaces (challenge tool batch poll timeoutPoll : Nat)
    (lo : 2 ≤ challenge) (hi : challenge < 2^31)
    (t : tool < 7) (b : batch < 16) (p : poll < 500) (q : timeoutPoll < 500) :
    1 < challenge ∧ challenge < 2147483648 + tool ∧
    2147483648 + tool < 2147483664 + batch ∧
    2147483664 + batch < 2147483680 ∧
    2147483680 < 2147483681 ∧ 2147483681 < 2147483682 ∧
    2147483682 < 2147483683 ∧ 2147483683 < 2147483700 + poll ∧
    2147483700 + poll < 2147484200 + timeoutPoll ∧ 2147484200 + timeoutPoll < 2^32 := by
  omega
end WorkerBatch
