import RkProofs.EndToEnd
import RkProofs.RustSnapshot
/-!
# One kernel isolation theorem

`rk_kernel_isolation` folds the separate pieces into a single statement:

1. Hardware level (`EndToEnd.rk_tenant_isolation`): on the shared machine, timing
   included, tenant `u`'s observations depend only on `u`'s own ops.
2. Kernel level with snapshots (`RustSnapshot.snapshot_noninterference`): over any
   trace of syscalls, freezes, restores and control-plane forks, `u`'s view and outputs
   are unchanged by purging every other tenant's ops. This subsumes the per-tenant
   memory/files/PIDs/DMA/quota/mount pieces of `RustIsolation.noninterference`.
3. Fork CSPRNG reseed (`RustSnapshot.fork_child_reseeded`): a forked child's RNG is
   the reseeded state and never replays the parent's stream.
-/
namespace RkProofs.Kernel
open FormLang FormLang.Tenancy FormLang.Tenancy.Link2 FormLang.RustAddrSpace
  FormLang.RustIsolation FormLang.RustSnapshot FormLang.RustSnapshotGen

theorem rk_kernel_isolation
    -- hardware layer
    (n : Nat) {s : AS} (hr : Reach s)
    (G : Grounded (VM n) Nat) (s0 : SetHw.S Nat)
    (hG : NI .included (G.toDesign (kp n).out) (v0 s0))
    (t : List ((kp n).Op Nat)) (ht : ∀ o ∈ t, OpAdmP n s o)
    -- kernel layer
    (c : IsoCfg) (hroots : RootsDisjoint c) (tr : List SOp)
    (u : Nat) (hcp : ∀ o ∈ tr, CpOk u o) :
    hobs n (frameOwner s) u t (h0 s0) =
        hobs n (frameOwner s) u
          (t.filter (fun o => decide ((kp n).owner o = u))) (h0 s0) ∧
      (sview c u (srun c tr sinit) = sview c u (srun c (spurge u tr) sinit) ∧
        souts c u tr sinit = souts c u (spurge u tr) sinit) ∧
      (∀ {st : SSys} {o k m now e S}, st.snaps o k = some S →
        (sstep c (.cpFork o k m now e) st).1.rng m = (thawRng S.rng S.ep e).1) :=
  ⟨EndToEnd.rk_tenant_isolation n hr G s0 hG u t ht,
   snapshot_noninterference c hroots u tr hcp,
   fun hs => (fork_child_reseeded c hs).1⟩

end RkProofs.Kernel
