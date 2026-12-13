import FormLang.Architecture.BootCacheLive
import FormLang.Architecture.BootCacheWalk

/-! Framekernel boot model: a shared page may service a read, but a successful
user write miss must target the active tenant's private frames. This uses the
upstream two-tenant image and normalized table words, not a refinement of the
Rust loader, arbitrary runtime mappings, or the effects of a data store. -/
namespace RkProofs.UpstreamBootCacheLive
open FormLang FormLang.X86 FormLang.Sys.KBootPages
open FormLang.Architecture.BootCacheLive FormLang.Architecture.BootCacheWalk

private theorem loads_cpl (ops : List (Nat × Nat)) (s : MSt) :
    (loads ops s).cpl = s.cpl := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih =>
    rcases op with ⟨rd, ra⟩
    rw [loads, ih]
    simp only [step]
    generalize xlate s (s.reg ra) false = r
    rcases r with ⟨_ | pa, tlb, cost, mem⟩ <;> rfl

/-- Prior loads may fault or populate caches. Only the final translation must
miss the TLB and avoid the kernel direct map. No initial TLB safety is assumed,
so this says nothing about the data returned by earlier hits. -/
theorem tenant_miss_after_loads {b : ByteArray} {t : Tenant} {s : MSt}
    (cert : accept b = true) (tables : Tables b s.mem) (job : s.cr3 = jobCR3 b t)
    (psc : PscSound s) (user : s.cpl = 3) (ops : List (Nat × Nat))
    (va p : Nat) (wr : Bool) (low : va < KBASE)
    (miss : hitOk (loads ops s) va wr = false)
    (success : (xlate (loads ops s) va wr).1 = some p) :
    ¬ privateByte (peer t) p ∧ (wr = true → privateByte t p) := by
  obtain ⟨live, sound⟩ := loads_preserve (live_of_job cert tables job) psc ops
  simp only [xlate, Nat.not_le.mpr low, miss, Bool.false_eq_true, ite_false] at success
  have walk := xmiss_walk live sound ((loads_cpl ops s).trans user) va wr p success
  simp only [accept, Bool.and_eq_true] at cert
  refine ⟨no_cross cert.1 t _ va p walk, ?_⟩
  intro write
  subst wr
  rcases confinement cert.1 t _ va p walk with shared | owned
  · exact False.elim (shared.2.2 rfl)
  · exact owned.1

end RkProofs.UpstreamBootCacheLive
