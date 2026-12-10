import RkProofs.BiosLoopCode

/-! Control and memory refinement for the paging path. `iters` never resets a
register or program counter: each next iteration consumes the previous CPU. The
invariant proves it is at the correct header before every non-final iteration. -/
namespace BiosPath
set_option maxRecDepth 8000
open BiosLoopCode BiosImage
open BiosPaging (asW W)

abbrev first (k : Loop) (l : Layout) := (k.params l).2.2.1
abbrev header (k : Loop) (l : Layout) := asW (k.params l).2.1
abbrev ops (k : Loop) (l : Layout) := (k.params l).2.2.2

def exitPC : Loop → W | .root => 51 | .fallback => 148 | .huge => 110
                      | .large => 188 | .mark => 210

def iters (k : Loop) (l : Layout) (s : Cpu) : Nat → Cpu
  | 0 => s
  | n+1 => exec (ops k l) (iters k l s n)

private theorem latch (k : Loop) (l : Layout) (s : Cpu) (hp : s.pc = header k l) :
    let t := exec (ops k l) s
    t.c = s.c+1 ∧ t.pc = if s.c+1 == asW (first k l+k.count) then exitPC k else header k l := by
  have shape (k : Loop) (s : Cpu) :
      let h := header k l
      let t := exec (ops k l) {s with pc := h}
      t.c = s.c+1 ∧ t.pc = if s.c+1 == asW (first k l+k.count) then exitPC k else h := by
    cases k with
    | root => exact ⟨(root_step l s).1, (root_step l s).2.1⟩
    | fallback => exact ⟨(fallback_step l s).1, (fallback_step l s).2.1⟩
    | huge => exact ⟨(huge_step l s).1, (huge_step l s).2.1⟩
    | large => exact ⟨(large_step l s).1, (large_step l s).2.1⟩
    | mark => exact ⟨(mmio_step l s).1, (mmio_step l s).2.1⟩
  have h := shape k s; dsimp only at h ⊢
  rw [← hp] at h ⊢; exact h

private theorem limit_bound (k : Loop) (l : Layout) : first k l+k.count < 2^32 := by
  cases k <;> dsimp only [first,Loop.params,Loop.count] <;> decide

/-- Dead registers do not affect any of the memory transitions. -/
theorem advance_eq (k : Loop) (l : Layout) (s seed : Cpu) : k.advance l s = k.advance l seed := by
  funext i m; rw [body_write,body_write]

private theorem live_memory (k : Loop) (l : Layout) (s seed : Cpu) (i : Nat)
    (hc : s.c = asW i) (hp : s.pc = header k l) :
    (exec (ops k l) s).mem = k.advance l seed i s.mem := by
  rw [← advance_eq k l s seed]
  change _ = (exec (ops k l) {s with c := asW i, pc := header k l}).mem
  rw [← hc, ← hp]

/-- Every intermediate execution has the exact live counter, latch destination,
and whole physical memory computed by the already-proved counted refinement. -/
theorem loop_inv (k : Loop) (l : Layout) (s : Cpu)
    (hc : s.c = asW (first k l)) (hp : s.pc = header k l) (n : Nat) (hn : n ≤ k.count) :
    let t := iters k l s n
    t.c = asW (first k l+n) ∧ t.pc = (if n = k.count then exitPC k else header k l) ∧
      t.mem = countMem (k.advance l s) (first k l) s.mem n := by
  induction n with
  | zero =>
    have nz : 0 ≠ k.count := by cases k <;> decide
    exact ⟨hc, by simpa only [iters,ite_eq_right nz] using hp, rfl⟩
  | succ n ih =>
    obtain ⟨c,p,m⟩ := ih (by omega)
    rw [ite_eq_right (by omega)] at p
    obtain ⟨cs,ps⟩ := latch k l _ p
    have ms := live_memory k l _ s _ c p
    have plus : asW (first k l+n)+1 = asW (first k l+n+1) := BitVec.ofNat_add_ofNat _ 1
    have bound := limit_bound k l
    have test : (asW (first k l+n+1) == asW (first k l+k.count)) = decide (n+1=k.count) := by
      apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq,decide_eq_true_eq]
      rw [← BitVec.toNat_inj]; simp only [asW,BitVec.toNat_ofNat]; omega
    rw [c,plus] at cs ps; rw [test] at ps
    exact ⟨cs, by simpa only [iters,decide_eq_true_eq] using ps, ms.trans (congrArg _ m)⟩

theorem loop_done (k : Loop) (l : Layout) (s : Cpu)
    (hc : s.c = asW (first k l)) (hp : s.pc = header k l) :
    let t := iters k l s k.count
    t.c = asW (first k l+k.count) ∧ t.pc = exitPC k ∧
      t.mem = countMem (k.advance l s) (first k l) s.mem k.count := by
  simpa only [ite_true, eq_self] using loop_inv k l s hc hp k.count (Nat.le_refl _)

attribute [local irreducible] iters

/-- Address and opcodes of the counter setup immediately preceding the header. -/
def initPC : Loop → W | .root => 11 | .fallback => 119 | .huge => 70 | .large => 148 | .mark => 188
def initOps : Loop → List Op | .mark => [.setC 1536] | _ => [.zeroC]

def phase (k : Loop) (l : Layout) (s : Cpu) := iters k l (exec (initOps k) s) k.count

def tableMem (k : Loop) (l : Layout) (seed : Cpu) (m : Memory) :=
  countMem (k.advance l seed) (first k l) m k.count

theorem phase_post (k : Loop) (l : Layout) (s seed : Cpu) (hp : s.pc = initPC k) :
    (phase k l s).pc = exitPC k ∧ (phase k l s).mem = tableMem k l seed s.mem := by
  let t := exec (initOps k) s
  have setup : t.c = asW (first k l) ∧ t.pc = header k l ∧ t.mem = s.mem := by
    cases k <;> dsimp only [t,initOps,exec,List.foldl_cons,List.foldl_nil,step] <;> rw [hp] <;>
      exact ⟨rfl,rfl,rfl⟩
  obtain ⟨_,p,m⟩ := loop_done k l t setup.1 setup.2.1
  refine ⟨p,?_⟩; change (iters k l t k.count).mem = _
  rw [m,advance_eq k l t seed,setup.2.2]; rfl

def selected (l : Layout) (hasHuge : Bool) (s : Cpu) : Cpu :=
  if hasHuge then exec (hugeMark l) (phase .huge l s)
  else phase .mark l (phase .large l (phase .fallback l s))

def selectedMemory (l : Layout) (hasHuge : Bool) (s : Cpu) : Memory :=
  if hasHuge then
    let m := tableMem .huge l s s.mem
    let a := asW (l.pdpt+3*8)
    put m a ((m a) ||| 0x18)
  else tableMem .mark l s (tableMem .large l s (tableMem .fallback l s s.mem))

theorem selected_post (l : Layout) (hasHuge : Bool) (s : Cpu)
    (hp : s.pc = (if hasHuge then 70 else 119)) :
    (selected l hasHuge s).pc = 210 ∧ (selected l hasHuge s).mem = selectedMemory l hasHuge s := by
  cases hasHuge with
  | true =>
    let t := phase .huge l s
    obtain ⟨p,m⟩ := phase_post .huge l s s hp
    change t.pc = 110 at p; change t.mem = _ at m
    have h := huge_mmio_step l t; dsimp only at h; rw [← p] at h
    change (exec (hugeMark l) t).pc = 210 ∧ (exec (hugeMark l) t).mem = _ at h
    exact ⟨h.1, by change (exec (hugeMark l) t).mem = _; rw [h.2,m]; rfl⟩
  | false =>
    obtain ⟨fp,fm⟩ := phase_post .fallback l s s hp
    obtain ⟨lp,lm⟩ := phase_post .large l _ s fp
    obtain ⟨mp,mm⟩ := phase_post .mark l _ s lp
    rw [lm,fm] at mm; exact ⟨mp,mm⟩

theorem selected_exit (l : Layout) (hasHuge : Bool) (s : Cpu)
    (hp : s.pc = (if hasHuge then 70 else 119)) : (selected l hasHuge s).pc = 210 :=
  (selected_post l hasHuge s hp).1

theorem selected_mem (l : Layout) (hasHuge : Bool) (s : Cpu)
    (hp : s.pc = (if hasHuge then 70 else 119)) : (selected l hasHuge s).mem = selectedMemory l hasHuge s :=
  (selected_post l hasHuge s hp).2
end BiosPath
