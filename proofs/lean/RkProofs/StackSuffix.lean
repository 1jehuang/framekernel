import RkProofs.StackFlush

namespace StackAlias
open FormLang.X86 PagedAlias

-- Each CPU sees a fixed memory image during this interval. The only events
-- modeled are flushes: no page-table writes, local refills or context changes.
def flushCPU (states : Nat → MSt) (cpu : Nat) : Nat → MSt :=
  fun i => if i = cpu then flush (states i) else states i

-- Later flushes, including nested flushes on the same CPU, cannot
-- re-introduce a stale translation. No ordering between CPUs is needed.
theorem projection (states : Nat → MSt) (cpu : Nat) (events : List Nat) :
    events.foldl flushCPU states cpu =
      if cpu ∈ events then flush (states cpu) else states cpu := by
  induction events generalizing states with
  | nil => simp
  | cons peer rest ih =>
    rw [List.foldl_cons, ih]
    by_cases same : cpu = peer
    · subst peer
      simp only [List.mem_cons, true_or, ite_true, flushCPU]
      split <;> rfl
    · simp [flushCPU, same]

-- A separate flush event for each target suffices. A scan need not
-- observe all ACK cells at the same instant or in event order.
theorem afterAllSuffix (states : Nat → MSt) (target : Nat → Prop) (events : List Nat)
    (covered : ∀ c, target c → c ∈ events) (cpu : Nat) (selected : target cpu)
    (va : Nat) (wr : Bool) :
    (paged (events.foldl flushCPU states cpu) va wr).1 = cold (states cpu) va wr := by
  rw [projection, ite_eq_left (covered cpu selected)]
  exact afterAll _ va wr
end StackAlias
