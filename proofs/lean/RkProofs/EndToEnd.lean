import RkProofs.RustAddrSpace

/-!
# End-to-end tenant isolation on shared hardware, from the Rust proofs

One statement composing pieces that were previously separate:

* **Rust address-space separation** (`RustAddrSpace.Reach`/`sep`): every
  reachable page-table/frame state is built only from steps whose
  preconditions are the Verus-proved Rust lemmas (`frame_spec` FA-1/FA-3/FA-4,
  `pt_core::lemma_cross_root`, `soft_bits_admitted`), pinned by
  `verus_facts_pinned`. Frame ownership `frameOwner` is *derived* from that
  state, not assumed.
* **The extracted uaccess gate** (`isValidUserRange`, generated from
  `crates/hal/src/uaccess.rs`): every Linux-tier and side-door access goes
  through the tenant's own root at a gate-accepted user address (`OpAdmP`).
* **The form-lang two-tier kernel theorem** (`Link2.full_end_to_end`):
  hardware refinement plus noninterference of the kernel design, given the
  grounded side-door design is noninterfering (`hG`).

Conclusion (`rk_tenant_isolation`): for every tenant `u` and every admitted
trace `t`, what `u` observes **on the shared hardware model** (results *and*
costs, i.e. timing included) is identical to what it observes when every
other tenant's operations are deleted. Other tenants cannot influence `u`,
not even through cost.

Trusted, stated honestly:
* the hardware model `SetHw` (cache sets, TLB, costs) of form-lang;
* `hG`: the grounded side-door design is noninterfering (a form-lang theorem
  for the chosen design, passed in here as a hypothesis);
* the Rust step relation `RustAddrSpace.Step` mirrors the Verus lemmas
  (drift-checked by `scripts/verify-lean-link.sh`, Verus checked by
  `scripts/verify-verus.sh`);
* `newShared` takes a never-private frame (documented in `RustAddrSpace`).
-/

namespace RkProofs.EndToEnd
open FormLang FormLang.Tenancy FormLang.Tenancy.Link2 FormLang.RustAddrSpace

variable (n : Nat)

/-- Purging commutes with the side-door `liftOp` (lifting keeps the owner). -/
theorem purge_lift (u : Nat) (t : List ((kp n).Op Nat)) :
    ((kp n).Kernel Nat).purge u (t.map (liftOp n)) =
      (t.filter (fun o => decide ((kp n).owner o = u))).map (liftOp n) := by
  induction t with
  | nil => rfl
  | cons o t ih =>
    simp only [List.map_cons, List.filter_cons, Design.purge] at ih ⊢
    have ho := owner_lift n o
    by_cases h : (kp n).owner o = u
    · have h' : (kp n).owner (liftOp n o) = u := ho.trans h
      simp only [h, h', decide_true, ite_true, List.map_cons]
      exact congrArg _ ih
    · have h' : ¬ (kp n).owner (liftOp n o) = u := by rw [ho]; exact h
      simp only [h, h', decide_false]
      exact ih

/-- **End-to-end tenant isolation, timing included.** In any address-space
state reachable through the Verus-proved Rust steps, for any trace whose every
access passes the extracted uaccess gate through the issuing tenant's own
root, tenant `u`'s hardware observation is unchanged by deleting all other
tenants' operations. -/
theorem rk_tenant_isolation {s : AS} (hr : Reach s)
    (G : Grounded (VM n) Nat) (s0 : SetHw.S Nat)
    (hG : NI .included (G.toDesign (kp n).out) (v0 s0))
    (u : Nat) (t : List ((kp n).Op Nat)) (h : ∀ o ∈ t, OpAdmP n s o) :
    hobs n (frameOwner s) u t (h0 s0) =
      hobs n (frameOwner s) u (t.filter (fun o => decide ((kp n).owner o = u))) (h0 s0) := by
  obtain ⟨_, hni, _⟩ := full_end_to_end n (frameOwner s) G s0 hG
  have hp : ∀ o ∈ t.filter (fun o => decide ((kp n).owner o = u)), OpAdmP n s o :=
    fun o ho => h o ((List.mem_filter.mp ho).1)
  rw [rust_paging_refines n s hr u t h s0, rust_paging_refines n s hr u _ hp s0,
    ← purge_lift n u t]
  have := hni u (t.map (liftOp n))
  have hm : ∀ {R : Type} (l : List (Nat × Cost R)), l.map (mask .included) = l := fun {_} l => by
    induction l with
    | nil => rfl
    | cons x l ih => simp only [List.map_cons, ih]; rfl
  rw [hm, hm] at this; exact this

end RkProofs.EndToEnd
