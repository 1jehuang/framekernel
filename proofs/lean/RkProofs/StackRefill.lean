import RkProofs.StackEncoding
namespace StackAlias
open FormLang.X86 PagedAlias

-- Carry both the actual fill and the A/D writes into the next access.
def access (s : MSt) (va : Nat) (wr : Bool) : MSt :=
  let r := paged s va wr
  { s with tlb := r.2.1, mem := r.2.2.2 }

theorem writeFill (s : MSt) (va : Nat) (l : Leaf) (kernel : s.cpl = 0)
    (hit : (walk s.mem (root s) va).1 = some l) (w : l.w = true) (u : l.u = false) :
    let t := access (flush s) va true
    look t.tlb (pcid t) (vpn va) = some (enc l true) := by
  have miss : hitOk (flush s) va true = false := by
    apply hitOk_none; simp [flush, step, look]
  have hw : walkFrom (flush s) va = walk s.mem (root s) va := by
    simp [walkFrom, start, flush, step, walk, root]
  have ok : allowed (flush s) true l.w l.u l.pk = true := by
    simp [allowed, flush, step, kernel, w, u]
  change look (paged (flush s) va true).2.1 (pcid (flush s)) (vpn va) = _
  simp only [paged, miss, Bool.false_eq_true, ite_false, xmiss, hw, hit, ok, ite_true]
  cases l.g <;> simp [look, flush, step, pcid, GTAG] <;> split <;> simp_all

-- Unrelated translations may update memory and fill either kind of entry.
theorem peerFill (s : MSt) (va other : Nat) (wr : Bool) (diff : vpn va ≠ vpn other)
    (q : Nat) : (access s other wr).tlb q (vpn va) = s.tlb q (vpn va) := by
  simp only [access, paged]
  split
  · rfl
  · unfold xmiss
    cases h : (walkFrom s other).1 with
    | none => simp [h]
    | some l =>
      by_cases ok : allowed s wr l.w l.u l.pk = true <;> simp [h, ok, diff]

def traffic (s : MSt) (xs : List (Nat × Bool)) :=
  xs.foldl (fun t e => access t e.1 e.2) s

theorem trafficStable (s : MSt) (va : Nat) (xs : List (Nat × Bool))
    (away : ∀ e ∈ xs, vpn va ≠ vpn e.1) :
    let t := traffic s xs
    t.cpl = s.cpl ∧ pcid t = pcid s ∧ ∀ q, t.tlb q (vpn va) = s.tlb q (vpn va) := by
  induction xs generalizing s with
  | nil => exact ⟨rfl, rfl, fun _ => rfl⟩
  | cons e xs ih =>
    obtain ⟨c, p, eq⟩ := ih (access s e.1 e.2) (fun a ha => away a (by simp [ha]))
    exact ⟨c, p, fun q => (eq q).trans (peerFill s va e.1 e.2 (away e (by simp)) q)⟩

theorem cachedStack (s : MSt) (pa : Nat) (wr : Bool) (kernel : s.cpl = 0)
    (bound : pa < 2^52) (pte : chain pa 3 (root s) s.mem)
    (xs : List (Nat × Bool)) (away : ∀ e ∈ xs, vpn (high + pa) ≠ vpn e.1) :
    let t := traffic (access (flush s) (high + pa) true) xs
    paged t (high + pa) wr = (some pa, t.tlb, 0, t.mem) := by
  obtain ⟨l,h,w,u,addr⟩ := translated _ _ _ pte
  have al : l.frame % 4096 = 0 := by unfold high at addr; omega
  obtain ⟨f,cw,cu,d⟩ := encoding l true w u al (by omega)
  let a := access (flush s) (high + pa) true
  let t := traffic a xs
  obtain ⟨c,p,eq⟩ := trafficStable a _ xs away
  have lk : look t.tlb (pcid t) (vpn (high + pa)) = some (enc l true) := by
    change look (traffic a xs).tlb (pcid (traffic a xs)) _ = _
    rw [p, look, eq, eq]
    exact writeFill s _ l kernel h w u
  have kt : t.cpl = 0 := c.trans kernel
  change paged t _ _ = (some pa, t.tlb, 0, t.mem)
  simp [paged, hitOk, lk, d, allowed, kt, cw, cu, f, addr]
end StackAlias
