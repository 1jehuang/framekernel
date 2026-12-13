import RkProofs.StackAlias

namespace StackAlias
open FormLang.X86

-- Form indexes table entries by slot, not byte displacement. `mem` is
-- the abstract table view, not the data-word projection in StackAlias.
abbrev large (n e : Nat) : Prop := (n = 1 ∨ n = 2) ∧ psBit e

def mapsBlock (e pa size : Nat) : Prop := e % 2^52 / size = pa / size

-- Require effective writability at every level and supervisor protection
-- at the root. Check leaf block numbers, not a walk result. Include the
-- hardware A-bit write before inspecting the next table.
def chain (pa : Nat) : Nat → Nat → (Nat → Nat) → Prop
  | n, b, mem =>
    let a := b + idx (high + pa) n
    let e := mem a
    present e ∧ wBit e ∧ (n = 3 → uBit e = false) ∧
    match n with
    | 0 => mapsBlock e pa 4096
    | k+1 => if large (k+1) e then mapsBlock e pa (2^(12+9*(k+1)))
      else chain pa k (nextBase e) (upd mem a (setA e))

private theorem walkChain (pa : Nat) (n b : Nat) (mem : Nat → Nat) (u x : Bool)
    (supervisor : n = 3 ∨ u = false) (h : chain pa n b mem) :
    ∃ l, (walkL (high + pa) n b true u x mem).1 = some l ∧
      l.w = true ∧ l.u = false ∧ l.frame + (high + pa) % 4096 = pa := by
  induction n generalizing b mem u x with
  | zero =>
    simp only [chain, mapsBlock] at h
    obtain ⟨p,w,_,f⟩ := h
    have hu : u = false := supervisor.resolve_left (by decide)
    rw [walkL]
    simp only [p,ite_true,w,hu,Bool.true_and,Bool.false_and,Option.some.injEq,
      exists_eq_left',true_and,nextBase,f]
    unfold high
    omega
  | succ k ih =>
    simp only [chain] at h
    obtain ⟨p,w,root,rest⟩ := h
    have hu : (u && uBit (mem (b + idx (high + pa) (k+1)))) = false := by
      rcases supervisor with eq|eq
      · simp [root eq]
      · simp [eq]
    rw [walkL]
    simp only [p,ite_true,w,hu,Bool.true_and]
    unfold large at rest
    split at rest
    · rename_i big
      rw [ite_eq_left big]
      unfold mapsBlock at rest
      simp only [Option.some.injEq, exists_eq_left', true_and, rest]
      rcases big.1 with h1|h2
      · have : k = 0 := by omega
        subst k; unfold high; omega
      · have : k = 1 := by omega
        subst k; unfold high; omega
    · rename_i small
      rw [ite_eq_right small]
      exact ih _ _ false _ (Or.inr rfl) rest

theorem translated (pa root : Nat) (mem : Nat → Nat) (h : chain pa 3 root mem) :
    ∃ l, (walk mem root (high + pa)).1 = some l ∧
      l.w = true ∧ l.u = false ∧ l.frame + (high + pa) % 4096 = pa :=
  walkChain pa 3 root mem true false (Or.inl rfl) h

-- A cold, complete walk. No assumption of a TLB or paging-structure
-- cache hit, or that a concurrent unmap cannot occur between walks.
def readStack (mem data : Nat → Nat) (root va : Nat) : Option Nat := do
  let l ← (walk mem root va).1
  if l.w && !l.u then some (data (l.frame + va % 4096)) else none

theorem arrayRead (pa root : Nat) (mem data r m : Nat → Nat)
    (pages : ∀ off, 64 ≤ off → off < 160 → off % 8 = 0 → chain (pa + off) 3 root mem)
    (stored : ∀ off, 64 ≤ off → off < 160 → off % 8 = 0 →
      data (pa + off) = CallerStack.stores.foldl (CallerStack.write r) m off)
    (assignment : Bool) (i : Nat) (hi : i < 6) :
    readStack mem data root (high + pa + CallerStack.base assignment + 8*i) =
      some (r (CallerStack.source assignment i)) := by
  let off := CallerStack.base assignment + 8*i
  have range : 64 ≤ off ∧ off < 160 ∧ off % 8 = 0 := by
    cases assignment <;> simp [off, CallerStack.base] <;> omega
  obtain ⟨l,hit,w,u,addr⟩ := translated _ root mem (pages off range.1 range.2.1 range.2.2)
  have val := (stored off range.1 range.2.1 range.2.2).trans (CallerStack.layout r m assignment i hi)
  rw [show high + pa + CallerStack.base assignment + 8*i = high + (pa + off) by unfold off; omega]
  simp [readStack, hit, w, u, addr, val]

-- Concrete witnesses for each termination level at PA 0x1238. The
-- direct-map PML4 slot is 256. All lower slots but PT[1] are zero.
private def fixture (size : Nat) (a : Nat) : Nat :=
  if a = 0x10100 then 0x11003 else
  if a = 0x11000 then (if size = 30 then 0x83 else 0x12003) else
  if a = 0x12000 then (if size = 21 then 0x83 else 0x13003) else
  if a = 0x13001 then 0x1003 else 0

example : chain 0x1238 3 0x10000 (fixture 12) := by
  simp [chain, fixture, idx, high, present, wBit, uBit, large, psBit, upd, nextBase, mapsBlock]
example : chain 0x1238 3 0x10000 (fixture 21) := by
  simp [chain, fixture, idx, high, present, wBit, uBit, large, psBit, upd, nextBase, mapsBlock]
example : chain 0x1238 3 0x10000 (fixture 30) := by
  simp [chain, fixture, idx, high, present, wBit, uBit, large, psBit, upd, nextBase, mapsBlock]
end StackAlias
