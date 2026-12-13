import RkProofs.StackRefill
namespace StackAlias.Publish
open FormLang.X86 PagedAlias

-- Atomic events on a coherent table image. Publication resets all flush
-- credit, even for CPUs whose TLB happened to be empty. A translation
-- consumes only its CPU's cold-cache credit; A/D updates are shared.
structure Fleet where
  mem : Nat → Nat
  localState : Nat → MSt

def view (f : Fleet) (i : Nat) : MSt := { f.localState i with mem := f.mem }

inductive Event where
  | publish (slot value : Nat)
  | invalidate (cpu : Nat)
  | translate (cpu va : Nat) (wr : Bool)

def run (f : Fleet) : Event → Fleet
  | .publish a v => { f with mem := upd f.mem a v }
  | .invalidate c => { f with localState := fun i => if i = c then flush (view f i) else f.localState i }
  | .translate c va wr =>
    let t := access (view f c) va wr
    ⟨t.mem, fun i => if i = c then t else f.localState i⟩

def credit (i : Nat) (b : Bool) : Event → Bool
  | .publish _ _ => false
  | .invalidate c => if i = c then true else b
  | .translate c _ _ => if i = c then false else b

theorem creditOrder :
    [Event.invalidate 0, .publish 4096 0, .invalidate 1].foldl (credit 0) false = false ∧
    [Event.publish 4096 0, .invalidate 0, .translate 1 high true].foldl (credit 0) false = true ∧
    [Event.invalidate 0, .translate 0 high false].foldl (credit 0) false = false := by
  decide

theorem emptyAfter (f : Fleet) (i : Nat) (xs : List Event) (b : Bool)
    (init : b = true → view f i = flush (view f i))
    (ok : xs.foldl (credit i) b = true) :
    view (xs.foldl run f) i = flush (view (xs.foldl run f) i) := by
  induction xs generalizing f b with
  | nil => exact init ok
  | cons e xs ih =>
    refine ih (run f e) (credit i b e) ?_ ok
    intro h
    cases e with
    | publish => contradiction
    | invalidate c =>
      by_cases eq : i = c
      · subst c; simp [view, run]; rfl
      · simpa [view, run, eq] using init (by simpa [credit, eq] using h)
    | translate c va wr =>
      have ne : i ≠ c := by intro eq; simp [credit, eq] at h
      have prior := init (by simpa [credit, ne] using h)
      have replace := congrArg (fun s : MSt => { s with mem := (run f (.translate c va wr)).mem }) prior
      simp only [view, run, ite_eq_right ne]
      exact replace

theorem fresh (f : Fleet) (i : Nat) (xs : List Event)
    (ok : xs.foldl (credit i) false = true) (va : Nat) (wr : Bool) :
    let t := view (xs.foldl run f) i
    (paged t va wr).1 = cold t va wr := by
  have h := emptyAfter f i xs false (by simp) ok
  exact (congrArg (fun s => (paged s va wr).1) h).trans (afterAll _ va wr)

-- Root slot 256 leads to a global 1 GiB leaf. Populate it through the
-- real miss path, then remove the leaf while CPU 0 still has a dirty hit.
private def boot : MSt where
  reg _ := 0
  mem _ := 0
  cr3 := 0
  tlb _ _ := none
  btb _ := none
  specCtrl := 0
  cpl := 0

private def retired : Fleet :=
  let f : Fleet := ⟨fun a => if a = 256 then 0x1003 else if a = 4096 then 0x183 else 0,
    fun _ => boot⟩
  [Event.invalidate 0, .translate 0 (high + 24) true, .publish 4096 0,
    .invalidate 1].foldl run f

theorem staleAfterPeer :
    (paged (view retired 0) (high + 24) true).1 = some 24 ∧
    cold (view retired 0) (high + 24) true = none ∧
    (paged (view (run retired (.invalidate 0)) 0) (high + 24) true).1 = none := by
  decide
end StackAlias.Publish
