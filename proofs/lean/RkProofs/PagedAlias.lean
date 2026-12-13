import FormLang.X86

open FormLang.X86
namespace PagedAlias

/-- Translate through paging even at direct-map addresses. -/
def paged (s : MSt) (va : Nat) (wr : Bool) :
    Option Nat × (Nat → Nat → Option Nat) × Nat × (Nat → Nat) :=
  if hitOk s va wr then
    let v := (look s.tlb (pcid s) (vpn va)).getD 0
    ((if allowed s wr (wBit v) (uBit v) (pkOf v) then some (fr v + va % 4096) else none),
      s.tlb, 0, s.mem)
  else xmiss s va wr

/-- Reference translation with neither TLB nor paging-structure cache. -/
def cold (s : MSt) (va : Nat) (wr : Bool) : Option Nat :=
  match (walk s.mem (root s) va).1 with
  | none => none
  | some L => if allowed s wr L.w L.u L.pk then some (L.frame + va % 4096) else none

theorem afterInv (s : MSt) (ra va : Nat) (wr : Bool)
    (same : vpn (s.reg ra) = vpn va) :
    (paged (step (.invlpg ra) s).1 va wr).1 = cold s va wr := by
  let t := (step (.invlpg ra) s).1
  have miss : look t.tlb (pcid t) (vpn va) = none := by
    change look (step (.invlpg ra) s).1.tlb (pcid s) (vpn va) = none
    simp [look, invlpg_spec, same]
  have hw : walkFrom t va = walk s.mem (root s) va :=
    psc_empty_root t va (invlpg_clears_psc ra s)
  change (paged t va wr).1 = cold s va wr
  simp only [paged, hitOk_none t va wr miss, Bool.false_eq_true, ite_false, xmiss, hw, cold]
  cases (walk s.mem (root s) va).1 with
  | none => rfl
  | some L => simp only [apply_ite Prod.fst] <;> rfl

end PagedAlias
