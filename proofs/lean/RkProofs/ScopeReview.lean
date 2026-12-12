/- Manual decision model of SERVERLESS-RELEASE-CONTRACT.md for one pinned
   candidate. Assume canonical authenticated principal IDs and validated
   metadata. This does not check signatures, evidence, or parser fidelity.

   Mutation checks from proofs/lean: run lean RkProofs/ScopeReview.lean,
   then pipe each changed version separately to lean --stdin. Expect failure:
   * Drop any row from complete or either conjunct from accepted.
   * Replace the identity test in complete with true.
   * Replace false in evaluate with complete r.
-/
namespace ScopeReview

inductive Row where
  | deviceCompletion | compilerArtifact | trustedControlPlane | residualChannels

inductive Role where
  | owner | security

inductive Decision where
  | pending | refuse | accept
  deriving DecidableEq

structure Review where
  ownerId : Nat
  securityId : Nat
  vote : Row → Role → Decision

def accepted (r : Review) (row : Row) : Bool :=
  r.vote row .owner == .accept && r.vote row .security == .accept

def complete (r : Review) : Bool :=
  r.ownerId != r.securityId && accepted r .deviceCompletion &&
    accepted r .compilerArtifact && accepted r .trustedControlPlane &&
    accepted r .residualChannels

theorem complete_iff (r : Review) : complete r = true ↔
    r.ownerId ≠ r.securityId ∧ ∀ row role, r.vote row role = .accept := by
  simp only [complete, accepted, Bool.and_eq_true, bne_iff_ne, beq_iff_eq]
  constructor
  · rintro ⟨⟨⟨⟨ids, dev⟩, comp⟩, trust⟩, channels⟩
    refine ⟨ids, ?_⟩
    intro row role
    cases row <;> cases role <;> simp_all
  · rintro ⟨ids, votes⟩
    simp [ids, votes]

theorem same_principal_blocked (r : Review) (h : r.ownerId = r.securityId) :
    complete r = false := by
  exact Bool.eq_false_iff.mpr fun ok => ((complete_iff r).mp ok).1 h

theorem pending_or_refusal_blocks (r : Review) (row : Row) (role : Role)
    (h : r.vote row role = .pending ∨ r.vote row role = .refuse) :
    complete r = false := by
  apply Bool.eq_false_iff.mpr
  intro ok
  rw [((complete_iff r).mp ok).2 row role] at h
  simp at h

structure Result where
  reviewComplete : Bool
  opensAdmission : Bool

def evaluate (r : Review) : Result := ⟨complete r, false⟩

theorem review_never_opens_admission (r : Review) :
    (evaluate r).opensAdmission = false := by rfl

example : evaluate ⟨1, 2, fun _ _ => .accept⟩ = ⟨true, false⟩ := by rfl

end ScopeReview
