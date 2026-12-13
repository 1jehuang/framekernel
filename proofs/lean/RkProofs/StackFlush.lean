import RkProofs.StackInvalidate
namespace StackAlias
open FormLang.X86 PagedAlias

-- HAL plan_all's INVPCID-capable branch, not the CR4.PGE fallback.
def flush (s : MSt) := (step (.invpcid 2 0 0) s).1

theorem afterAll (s : MSt) (va : Nat) (wr : Bool) :
    (paged (flush s) va wr).1 = cold s va wr := by
  have miss : look (flush s).tlb (pcid (flush s)) (vpn va) = none := by
    simp [flush, step, look]
  have hw : walkFrom (flush s) va = walk s.mem (root s) va := by
    simp [walkFrom, start, flush, step, walk, root]
  simp only [paged, hitOk_none _ va wr miss, Bool.false_eq_true, ite_false, xmiss, hw, cold]
  cases (walk s.mem (root s) va).1 with
  | none => rfl
  | some l =>
    have eq : allowed (flush s) wr l.w l.u l.pk = allowed s wr l.w l.u l.pk := rfl
    by_cases ok : allowed s wr l.w l.u l.pk = true <;> simp [eq, ok]

theorem guardFault (s : MSt) (va : Nat) (wr : Bool)
    (removed : (walk s.mem (root s) va).1 = none) :
    (paged (flush s) va wr).1 = none := by
  simp [afterAll, cold, removed]

theorem stackAccess (s : MSt) (pa : Nat) (wr : Bool) (kernel : s.cpl = 0)
    (pte : chain pa 3 (root s) s.mem) :
    (paged (flush s) (high + pa) wr).1 = some pa := by
  obtain ⟨l,hit,w,u,addr⟩ := translated _ _ _ pte
  simp [afterAll, cold, hit, allowed, kernel, w, u, addr]
end StackAlias
