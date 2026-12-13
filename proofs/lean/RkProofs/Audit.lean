import RkProofs
import RkProofs.RustCost
/-! Axiom audit: every headline theorem must depend only on propext, Classical.choice, Quot.sound. -/
#print axioms RkProofs.EndToEnd.rk_tenant_isolation
#print axioms FormLang.RustAddrSpace.rust_paging_refines
#print axioms FormLang.RustAddrSpace.verus_facts_pinned
#print axioms FormLang.RustTenancyLink.rust_admitted_refines
#print axioms FormLang.RustTenancyLink.rust_uaccess_refines
#print axioms RkProofs.RustPtCross.map_leaf_same
#print axioms RkProofs.RustPtCross.unmap_leaf_same
#print axioms RkProofs.RustPtCross.rust_map_refines
#print axioms RkProofs.RustPtCross.rust_unmap_refines
#print axioms RkProofs.RustCheckSpec.check_iff
#print axioms RkProofs.RustCost.worst_case
#print axioms RkProofs.RustCost.snapshot_fork_cycles
#print axioms RkProofs.RustCost.conservation
#print axioms RkProofs.RustCost.idle_never_billed
#print axioms RkProofs.RustCost.bills_only_running
#print axioms RkProofs.RustCost.charge_implements_step
#print axioms RkProofs.RustCost.billing_facts_pinned
#print axioms RkProofs.Kernel.rk_kernel_isolation
#print axioms FormLang.RustSnapshot.snapshot_noninterference
#print axioms FormLang.RustSnapshot.fork_child_reseeded
#print axioms FormLang.RustSnapshot.freeze_restore_clock
#print axioms FormLang.RustSnapshot.restore_child_reseeded
#print axioms FormLang.RustSnapshot.snapshot_facts_pinned
#print axioms FormLang.RustIsolation.noninterference
#print axioms UpstreamKScrub.scrub_frames
#print axioms UpstreamKScrub.tenant_reuse
#print axioms RkProofs.UpstreamKGuest.invocation_bound
#print axioms RkProofs.UpstreamBootCacheLive.tenant_miss_after_loads
#print axioms RkProofs.InvocationReuse.independent
#print axioms RkProofs.InvocationReuse.exterior
#print axioms RkProofs.InvocationReuse.bounded_reuse
#print axioms RkProofs.FormFrameBridge.same_bytes
