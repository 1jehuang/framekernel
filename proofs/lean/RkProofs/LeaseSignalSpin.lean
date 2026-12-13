import RkProofs.LeaseSpin
import RkProofs.LeaseSignals

/- One owner dock and one live thread. Y projects the protected state, not
   a physical packed store. The trace assumes faithful projection at each
   guarded edit and no unmodelled writes. It does not assume a coherent
   read at acquisition or a stable process snapshot across edits. -/
namespace LeaseSignalSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin
open RkProofs.LeaseSignals (Edit Mask step latest pendingWrite blockedWrite history_bits)

abbrev Image := RkProofs.LeaseSignals.State Unit Unit
abbrev Pair := Image × Image

def applyBoth (p : Pair) (ps ts : List Edit) : Pair :=
  (ps.foldl step p.1, ts.foldl step p.2)

inductive Trace (decode : Nat → Pair) : State → State → List Edit → List Edit → Prop where
  | start (s) : Trace decode s s [] []
  | unchanged {s t u ps ts} : Trace decode s t ps ts → Move t u → u.value = t.value →
      Trace decode s u ps ts
  | commit {s t f : State} {i th m v ps ts a b} : Trace decode s t ps ts → t.pc i = .held →
      Inspect i t f → (hi : i < f.hw.ths.length) →
      Act f.hw.ths[i] f.hw.mem (f.pc i) f.value th m .held v →
      decode v = applyBoth (decode (load t i)) a b →
      Trace decode s (advance f i th m .held v) (ps ++ a) (ts ++ b)

theorem serial {decode s t ps ts} (trace : Trace decode s t ps ts) (init : Inv s) :
    Inv t ∧ decode t.value = applyBoth (decode s.value) ps ts := by
  induction trace with
  | start => exact ⟨init, rfl⟩
  | unchanged _ move eq ih => exact ⟨step_inv ih.1 move, eq.symm ▸ ih.2⟩
  | @commit t f i th m v ps ts a b _ held path hi act edit ih =>
    obtain ⟨_, valid, _, _⟩ := guarded path ih.1 held
    refine ⟨step_inv valid (.cpu hi act), ?_⟩
    unfold load at edit
    rw [publication ih.1 held, ih.2] at edit
    change decode v = _
    rw [edit]
    simp [applyBoth, List.foldl_append]

def ready (p : Pair) (fault : Mask) :=
  (p.1.pending ||| (p.2.pending ||| fault)) &&& ~~~p.2.blocked

/-- The last observer can apply the fault at handback to its visible
    snapshot. Neither the process nor the thread mask is frozen. -/
theorem visible {decode s t f ps ts i} (trace : Trace decode s t ps ts) (init : Inv s)
    (held : t.pc i = .held) (path : Inspect i t f) (fault : Mask) (j : Fin 64) :
    (ready (decode (load f i)) fault).getLsbD j =
      ((latest (pendingWrite j) ps (decode s.value).1.pending[j] ||
        latest (pendingWrite j) ts (decode s.value).2.pending[j] || fault[j]) &&
        !latest (blockedWrite j) ts (decode s.value).2.blocked[j]) := by
  obtain ⟨valid, history⟩ := serial trace init
  obtain ⟨_, final, owner, stable⟩ := guarded path valid held
  unfold load
  rw [publication final owner, stable, history]
  obtain ⟨hp, _⟩ := history_bits (decode s.value).1 ps j
  obtain ⟨ht, hb⟩ := history_bits (decode s.value).2 ts j
  simp only [ready, applyBoth, BitVec.getLsbD_and, BitVec.getLsbD_not, BitVec.getLsbD_or,
    hp, ht, hb, Bool.or_assoc]
  simp
end LeaseSignalSpin

namespace LeaseSignalSpin
open FormLang.Sys.Tso FormLang.Sys.Tso.Spin LeaseSpin

open FormLang.Isa (upd)
private def initial : State :=
  start [([.cmpxchg 2 0 0 1, .basic (.st 1 1), .basic (.st 0 0)], id),
    ([.cmpxchg 2 0 0 1, .cmpxchg 2 0 0 1, .basic (.ld 3 1)], id)] (fun _ => 0)
private def locked : State :=
  advance initial 0 ⟨[.basic (.st 1 1), .basic (.st 0 0)], upd id 2 0, []⟩ (upd initial.hw.mem X 1) .held 0
private def issued : State :=
  advance locked 0 ⟨[.basic (.st 0 0)], upd id 2 0, [(Y,1)]⟩ locked.hw.mem .held 1
private def sample (n : Nat) : Pair :=
  (⟨(), (), 0, 0⟩, ⟨(), (), BitVec.ofNat 64 n, 0⟩)

/-- A real successful CAS and a buffered post. Reading RAM rather than
    forwarding the holder's own store would lose the newly posted bit. -/
theorem buffered_post : Inv initial ∧ Trace sample initial issued [] [.post 1] ∧
    issued.hw.mem Y = 0 ∧ ready (sample (load issued 0)) 0 = 1 := by
  have cas : Move initial locked := by
    apply Move.cpu (i := 0) (by decide)
    exact Act.cas (r := id) (d := 2) (a := 0) (e := 0) (n := 1) (q := .idle) (by decide) rfl rfl rfl
  have acquired : Trace sample initial locked [] [] := .unchanged (.start _) cas rfl
  refine ⟨init_inv _ _, ?_, rfl, by decide⟩
  apply Trace.commit (a := []) (b := [.post 1]) acquired (i := 0) rfl (.done _) (by decide)
  · exact Act.write (a := 1) (s := 1) (r := upd id 2 0) (b := []) rfl
  · rfl
private def released :=
  advance issued 0 ⟨[], upd id 2 0, [(Y,1),(X,0)]⟩ issued.hw.mem .idle 1
private def lost :=
  advance released 1 ⟨[.cmpxchg 2 0 0 1, .basic (.ld 3 1)], upd id 2 1, []⟩ released.hw.mem .idle 1
private def posted :=
  advance lost 0 ⟨[], upd id 2 0, [(X,0)]⟩ (upd lost.hw.mem Y 1) .idle 1
private def free :=
  advance posted 0 ⟨[], upd id 2 0, []⟩ (upd posted.hw.mem X 0) .idle 1
private def won :=
  advance free 1 ⟨[.basic (.ld 3 1)], upd (upd id 2 1) 2 0, []⟩ (upd free.hw.mem X 1) .held 1
private def observed :=
  advance won 1 ⟨[], upd (upd (upd id 2 1) 2 0) 3 (load won 1), []⟩ won.hw.mem .held 1

/-- A competing CAS loses while release is buffered. FIFO drains the post
    first; after retry the peer's actual load instruction sees the bit. -/
theorem peer_retry : Trace sample initial observed [] [.post 1] ∧
    lost.pc 1 = .idle ∧ posted.hw.mem X = 1 ∧ posted.hw.mem Y = 1 ∧
    observed.pc 1 = .held ∧ ready (sample (observed.hw.ths[1].regs 3)) 0 = 1 := by
  have a : Move issued released := by
    apply Move.cpu (i := 0) (by decide)
    exact Act.release (r := upd id 2 0) (a := 0) (s := 0) (b := [(Y,1)]) (by decide) rfl rfl
  have b : Move released lost := by
    apply Move.cpu (i := 1) (by decide)
    exact Act.cas (r := id) (d := 2) (a := 0) (e := 0) (n := 1) (q := .idle) (by decide) rfl rfl rfl
  have c : Move lost posted := by
    apply Move.cpu (i := 0) (by decide)
    exact Act.flush (a := Y) (w := 1)
  have d : Move posted free := by
    apply Move.cpu (i := 0) (by decide)
    exact Act.flush (a := X) (w := 0)
  have e : Move free won := by
    apply Move.cpu (i := 1) (by decide)
    exact Act.cas (r := upd id 2 1) (d := 2) (a := 0) (e := 0) (n := 1) (q := .idle) (by decide) rfl rfl rfl
  have f : Move won observed := by
    apply Move.cpu (i := 1) (by decide)
    exact Act.read (r := upd (upd id 2 1) 2 0) (a := 1) (d := 3) (b := []) rfl
  refine ⟨?_, rfl, rfl, rfl, rfl, by decide⟩
  exact ((((((buffered_post.2.1.unchanged a rfl).unchanged b rfl).unchanged c rfl).unchanged d rfl).unchanged e rfl).unchanged f rfl)
end LeaseSignalSpin
