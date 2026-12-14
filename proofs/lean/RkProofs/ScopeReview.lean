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

-- Model the worksheet before reducing its per-row names to one ordered pair.
-- Equality is on canonical IDs, not on unauthenticated display strings.
structure Worksheet where
  ids : Row → Nat × Nat
  votes : Row → Role → Decision

def project (w : Worksheet) : Review :=
  ⟨(w.ids .deviceCompletion).1, (w.ids .deviceCompletion).2, w.votes⟩

def consistent (w : Worksheet) : Bool :=
  w.ids .compilerArtifact == w.ids .deviceCompletion &&
  w.ids .trustedControlPlane == w.ids .deviceCompletion &&
  w.ids .residualChannels == w.ids .deviceCompletion

def evaluateSheet (w : Worksheet) : Result :=
  ⟨consistent w && complete (project w), false⟩

theorem sheet_iff (w : Worksheet) : (evaluateSheet w).reviewComplete = true ↔
    (∀ a b, w.ids a = w.ids b) ∧ (∀ a, (w.ids a).1 ≠ (w.ids a).2) ∧
      ∀ row role, w.votes row role = .accept := by
  simp only [evaluateSheet, Bool.and_eq_true, consistent, beq_iff_eq, complete_iff, project]
  constructor
  · rintro ⟨⟨⟨comp, trust⟩, channel⟩, distinct, votes⟩
    have same (a : Row) : w.ids a = w.ids .deviceCompletion := by
      cases a <;> first | rfl | assumption
    exact ⟨fun a b => (same a).trans (same b).symm, fun a => by rw [same a]; exact distinct, votes⟩
  · rintro ⟨same, distinct, votes⟩
    exact ⟨⟨⟨same _ _, same _ _⟩, same _ _⟩, distinct _, votes⟩

theorem sheet_closed (w : Worksheet) : (evaluateSheet w).opensAdmission = false := by rfl

end ScopeReview
