import RkProofs.UpstreamKGuest
import FormLang.Sys.KScrub

/-! Two invocations can use different physical frames and differ everywhere
outside them. The loader overwrites a common prefix with the new program.
This is a Form ISA result, not a refinement of the Linux exec-worker. -/
namespace RkProofs.InvocationReuse
open FormLang Isa Sys KGuest

def loadPrefix (mem code : Nat → Nat) (base used j : Nat) : Nat :=
  if base ≤ j ∧ j < base + used then code (j - base) else mem j

private theorem relocate (m m' : Nat → Nat) (a p q n g : Nat)
    (agree : ∀ j, j < min n g → m (p+j) = m' (q+j)) :
    interpret m a p n g = interpret m' a q n g := by
  induction n generalizing a p q g with
  | zero => rfl
  | succ n ih =>
    cases g with
    | zero => rfl
    | succ g =>
      simp only [interpret, show m p = m' q from agree 0 (by omega)]
      cases step a (m' q) with
      | none => rfl
      | some v =>
        apply ih v (p+1) (q+1) g
        intro j hj
        simpa only [Nat.add_assoc] using agree (1+j) (by omega)

theorem independent {a b x y : MSt} {c d : Cost Res}
    (ha : Eval (gen KScrub.scrub) a x c) (hb : Eval (gen KScrub.scrub) b y d)
    (fa : a.regs 1 = 512) (fb : b.regs 1 = 512)
    (code : Nat → Nat) (used acc n gas : Nat)
    (fits : min n gas ≤ 512) :
    c = d ∧ interpret (loadPrefix x.mem code (a.regs 0) used) acc (a.regs 0) n gas =
      interpret (loadPrefix y.mem code (b.regs 0) used) acc (b.regs 0) n gas := by
  constructor
  · rw [(KScrub.result ha).1, (KScrub.result hb).1, fa, fb]
  · suffices h : ∀ (s t : MSt) (k : Cost Res), Eval (gen KScrub.scrub) s t k →
        s.regs 1 = 512 → interpret (loadPrefix t.mem code (s.regs 0) used) acc (s.regs 0) n gas =
          interpret (fun i => if i < used then code i else 0) acc 0 n gas from
      (h a x c ha fa).trans (h b y d hb fb).symm
    intro s t k he size
    generalize hp : s.regs 0 = p
    have span : ∀ j, j < min n gas → loadPrefix t.mem code p used (p+j) =
        (if j < used then code j else 0) := by
      intro j hj
      subst p
      simp [loadPrefix, KScrub.full_clear he j (by omega)]
    generalize loadPrefix t.mem code p used = m at *
    exact relocate m (fun i => if i < used then code i else 0) acc p 0 n gas (by simpa using span)

/-- Loading an admitted prefix after scrub leaves every other frame intact. -/
theorem exterior {s t : MSt} {c : Cost Res} (he : Eval (gen KScrub.scrub) s t c)
    (size : s.regs 1 = 512) (code : Nat → Nat) (used j : Nat) (fits : used ≤ 512)
    (outside : j < s.regs 0 ∨ s.regs 0 + 512 ≤ j) :
    loadPrefix t.mem code (s.regs 0) used j = s.mem j := by
  unfold loadPrefix
  rw [ite_eq_right (by omega), KScrub.isolation he j (by omega)]

open UpstreamKGuest

def prepared (z s t : MSt) (code : Nat → Nat) (n acc used limit : Nat) : Prop :=
  z.mem = loadPrefix t.mem code (s.regs 0) n ∧ z.regs 0 = acc ∧ z.regs 1 = s.regs 0 ∧
    z.regs 2 = n ∧ z.regs 3 = invocationGas used limit

/-- Observable status and byte agree for two admitted ISA invocations.
Neither scratch registers nor instruction traces are observations here. -/
theorem bounded_reuse {a b x y : MSt} {c d : Cost Res}
    (ha : Eval (gen KScrub.scrub) a x c) (hb : Eval (gen KScrub.scrub) b y d)
    (fa : a.regs 1 = 512) (fb : b.regs 1 = 512)
    (code : Nat → Nat) (n acc used limit : Nat) (fits : n ≤ 512)
    (byte : acc < 256) (admit : used + 12 ≤ limit)
    (u v : MSt) (left : prepared u a x code n acc used limit)
    (right : prepared v b y code n acc used limit) :
    ∃ r q i j, Steps (compile (gen guest)) 0 u (compile (gen guest)).length r i ∧
      Steps (compile (gen guest)) 0 v (compile (gen guest)).length q j ∧
      used + i.get .instr ≤ limit ∧ used + j.get .instr ≤ limit ∧
      r.regs 4 = q.regs 4 ∧ r.regs 5 = q.regs 5 := by
  obtain ⟨mu, au, pu, nu, gu⟩ := left
  obtain ⟨mv, av, pv, nv, gv⟩ := right
  obtain ⟨r, i, run, hr, ir, _⟩ := invocation_bound u used limit admit (by omega) gu
  obtain ⟨q, j, run', hq, iq, _⟩ := invocation_bound v used limit admit (by omega) gv
  refine ⟨r, q, i, j, run, run', ir, iq, ?_⟩
  have same := (independent ha hb fa fb code n acc n (invocationGas used limit) (by omega)).2
  rw [hr.output.status, hq.output.status, hr.output.result, hq.output.result,
      mu, au, pu, nu, gu, mv, av, pv, nv, gv, same]
  exact ⟨rfl, rfl⟩

end RkProofs.InvocationReuse
