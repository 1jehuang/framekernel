import RkProofs.PagedAlias
import RkProofs.StackWalk
namespace StackAlias
open FormLang.X86

def invalidate (s : MSt) (a : Nat) := (step (.invlpg a) s).1

-- Both invalidations operate on the same CPU with no intervening steps.
theorem commute (s : MSt) (a b : Nat) :
    invalidate (invalidate s a) b = invalidate (invalidate s b) a := by
  have tlb : (invalidate (invalidate s a) b).tlb = (invalidate (invalidate s b) a).tlb := by
    funext q v
    simp only [invalidate, step, invPage, pcid]
    repeat' split
    all_goals first | rfl | contradiction
  unfold invalidate at *
  simp only [step] at *
  rw [tlb]
  <;> rfl

-- Every byte, including the end of a word straddling a line, falls on
-- one of the two endpoint pages. The two pages need not be distinct.
theorem endpoint (sp off : Nat) (lo : 64 ≤ off) (hi : off < 160) :
    vpn (sp + 64) = vpn (sp + off) ∨ vpn (sp + 159) = vpn (sp + off) := by
  unfold vpn
  omega

open PagedAlias

/-- Independent first access after local invalidation. The initial local,
    global and paging structure caches are arbitrary. No remote CPU claim. -/
theorem afterPair (s : MSt) (a b pa off : Nat) (wr : Bool)
    (first : s.reg a = high + pa + 64) (last : s.reg b = high + pa + 159)
    (lo : 64 ≤ off) (hi : off < 160) (kernel : s.cpl = 0)
    (pte : chain (pa + off) 3 (root s) s.mem) :
    (paged (invalidate (invalidate s a) b) (high + pa + off) wr).1 = some (pa + off) := by
  have reference : cold s (high + pa + off) wr = some (pa + off) := by
    obtain ⟨l,hit,w,u,addr⟩ := translated _ _ _ pte
    rw [Nat.add_assoc]
    simp [cold, hit, allowed, kernel, w, u, addr]
  refine Eq.trans ?_ reference
  rcases endpoint (high + pa) off lo hi with left|right
  · rw [commute]
    exact afterInv (invalidate s b) a _ wr (by change vpn (s.reg a) = _; rw [first]; exact left)
  · exact afterInv (invalidate s a) b _ wr (by change vpn (s.reg b) = _; rw [last]; exact right)

-- SP at high+3968: only the second array crosses the page boundary.
-- The tables are absent but a stale global translation remains on page 1.
private def stale : MSt where
  reg i := if i = 0 then high + 4032 else high + 4127
  mem _ := 0
  cr3 := 0
  tlb q v := if q = GTAG ∧ v = vpn (high + 4096) then some 0x8042 else none
  btb _ := none
  specCtrl := 0

theorem splitPage :
    (paged (invalidate stale 0) (high + 4120) true).1 = some 0x8018 ∧
    (paged (step (.invpcid 1 0 1) stale).1 (high + 4120) true).1 = some 0x8018 ∧
    (paged (invalidate (invalidate stale 0) 1) (high + 4120) true).1 = none := by
  decide
end StackAlias
