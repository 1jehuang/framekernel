import RkProofs.WorkerPipes
import RkProofs.PipeTransfer

namespace WorkerPipeCut
open WorkerPipes PipeTransfer

-- Both FD lookups may traverse different chains, even through a receiver
-- table that has reused the source slot. The issue event is the successful
-- serial RMW, not FD installation, sendmsg, recvmsg or lookup time.
-- Assume faithful strong-reference capture, identity comparison, distinct
-- modification positions, AcqRel synchronization and counter coherence.
theorem transferred_cut {f xs} (v : Observation Nat f xs)
    {last} (adj : ∀ k, k < last → v.hb k (k+1)) (cut : v.load ≤ last)
    (positions : ∀ x ∈ xs, v.issue x ≤ last ∧ v.issue x ≠ v.load)
    (positive : 0 < f) (bounded : ∀ x ∈ xs, x < limit)
    {t u : Table} {a b : Nat} {i o r w : Pipe} (ri wo : List Hop)
    (sourceIn : t a = some i) (sourceOut : u b = some o)
    (issuedIn : i.serial ∈ xs) (issuedOut : o.serial ∈ xs)
    (read : follow t a ri = some r) (write : follow u b wo = some w) :
    eligible f r.serial w.serial (r.identity == w.identity) ↔
      i.identity ≠ o.identity ∧ v.load < v.issue i.serial ∧ v.load < v.issue o.serial := by
  rw [preserve, sourceIn] at read
  rw [preserve, sourceOut] at write
  cases Option.some.inj read
  cases Option.some.inj write
  simp [eligible, positive, bounded _ issuedIn, bounded _ issuedOut,
        rmw_cut v adj cut positions issuedIn, rmw_cut v adj cut positions issuedOut]

-- Unissued sentinel endpoints (restored copies or exhaustion) never qualify.
theorem sentinel {f i o same} (h : i = 0 ∨ o = 0) : ¬ eligible f i o same := by
  unfold eligible
  omega
end WorkerPipeCut
