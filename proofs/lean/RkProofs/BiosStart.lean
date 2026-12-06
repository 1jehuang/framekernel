import RkProofs.BiosCertificate
import RkProofs.BiosLoopCode
import RkProofs.BiosPrologue

/-! Compose the successful-path bootstrap models. PCs before the mode switch
are entry-relative. Root iterations carry the actual memory and registers into
the next iteration. Other counted blocks are certified on their table/PC
projections, not interpreted as one full instruction-machine trace. -/
namespace BiosStart
open BiosImage

abbrev CpuFn := BiosPrologue.W → BiosPrologue.W → BiosPrologue.Out

def start (l : Layout) (cpu : CpuFn) (s : BiosPrologue.State) (i : BiosHandoff.Input) :=
  BiosPrologue.exec cpu {s with a := i.magic, b := i.mbi, ip := 0} (BiosPrologue.prologue l)
def project (t : BiosPrologue.State) : BiosLoopCode.Cpu := ⟨t.a,t.c,t.d,t.zf,t.ip,t.mem⟩
def roots (l : Layout) (s : BiosLoopCode.Cpu) : Nat → BiosLoopCode.Cpu
  | 0 => s
  | n+1 => BiosLoopCode.exec (BiosLoopCode.rootBody l) (roots l s n)

theorem root_latch (l : Layout) (s : BiosLoopCode.Cpu) (hc : s.c = 0) (hp : s.pc = 13)
    (n : Nat) (bound : n ≤ 64) :
    (roots l s n).c = BiosPaging.asW n ∧ (roots l s n).pc = (if n = 64 then 51 else 13) := by
  induction n with
  | zero => exact ⟨hc,hp⟩
  | succ n ih =>
    obtain ⟨c,p⟩ := ih (by omega)
    rw [ite_eq_right (by omega)] at p
    have st := BiosLoopCode.root_step l (roots l s n)
    unfold BiosLoopCode.post at st
    rw [← p] at st
    have cstep := st.1
    have pstep := st.2.1
    change (roots l s (n+1)).c = (roots l s n).c+1 at cstep
    change (roots l s (n+1)).pc = (if (roots l s n).c+1 == 64 then 51 else (roots l s n).pc) at pstep
    rw [c] at cstep pstep
    rw [p] at pstep
    have add : BiosPaging.asW n + 1 = BiosPaging.asW (n+1) := BitVec.ofNat_add_ofNat n 1
    have test : (BiosPaging.asW (n+1) == 64) = decide (n+1 = 64) := by
      apply Bool.eq_iff_iff.mpr; simp only [beq_iff_eq, decide_eq_true_eq]
      change BitVec.ofNat 32 (n+1) = BitVec.ofNat 32 64 ↔ _
      rw [← BitVec.toNat_inj]; simp only [BitVec.toNat_ofNat]; omega
    exact ⟨cstep.trans add, by rw [add, test] at pstep; simpa only [decide_eq_true_eq] using pstep⟩

attribute [local irreducible] roots

def beforeDispatch (l : Layout) (cpu : CpuFn) (s : BiosPrologue.State) (i : BiosHandoff.Input) :=
  let t := start l cpu s i
  let r := roots l (project t) 64
  {t with a := r.a, c := r.c, d := r.d, ip := r.pc, zf := r.z, mem := r.mem}

def afterDispatch (l : Layout) (cpu : CpuFn) (s : BiosPrologue.State) (i : BiosHandoff.Input) :=
  BiosPrologue.exec cpu (beforeDispatch l cpu s i) BiosPrologue.dispatch

def feature (cpu : CpuFn) := decide ((cpu 0x80000001 64).d &&& 0x4000000 ≠ 0)

def Counted (l : Layout) : Prop := ∀ (k : BiosLoopCode.Loop) (s : BiosLoopCode.Cpu) (m : BiosLoopCode.Memory) (j : Nat), j < 2^29 →
    let (base,_,first,_) := k.params l
    BiosLoopCode.slot base (BiosLoopCode.countMem (k.advance l s) first m k.count) j =
      BiosPaging.run (fun i e => (k.write l i e).entry e) first k.count (BiosLoopCode.slot base m) j

/-- Every counted block is present at its claimed PC in the extracted bytes. -/
def LoopBytes (x : BiosCertificate.Elf) : Prop := ∀ k : BiosLoopCode.Loop,
  let (_,pc,_,ops) := k.params x.layout
  let bytes := ops.flatMap BiosLoopCode.enc
  (x.code32.drop pc).take bytes.length = bytes

theorem loop_bytes (x : BiosCertificate.Elf) (ok : x.Valid) : LoopBytes x := by
  intro k; rw [ok.2.2.1]; cases k with
  | root => exact BiosLoopCode.slice_13 _
  | fallback => exact BiosLoopCode.slice_121 _
  | huge => exact BiosLoopCode.slice_72 _
  | large => exact BiosLoopCode.slice_150 _
  | mark => exact BiosLoopCode.slice_193 _

theorem handoff (x : BiosCertificate.Elf) (ok : x.Valid) (cpu : CpuFn) (s : BiosPrologue.State)
    (e : BiosBoot.Environment) (ready : e.Ready) (i : BiosHandoff.Input) :
    let t := afterDispatch x.layout cpu s i
    let b := feature cpu
    let o := BiosModeCode.execute x.layout {i with magic := t.di, mbi := t.si}
    x.code32.take 13 = (BiosPrologue.prologue x.layout).flatMap BiosPrologue.bytes ∧
    (x.code32.drop 51).take 19 = BiosPrologue.dispatch.flatMap BiosPrologue.bytes ∧ LoopBytes x ∧ Counted x.layout ∧
    x.code32.drop 210 = (BiosModeCode.protectedOps x.layout).flatMap BiosModeCode.encode ∧
    x.code64 = (BiosModeCode.longOps x.layout).flatMap BiosModeCode.encode ++ [0xf4,0xeb,0xfd] ∧
    x.gdt = descriptors x.layout ∧
    t.di = i.magic ∧ t.si = i.mbi ∧ t.ip = (if b then 70 else 119) ∧
    o.mode = .long64 ∧ o.rip = BitVec.ofNat 64 x.layout.main ∧ o.cr3 = BiosPaging.asW x.layout.pml4 ∧
    o.rdi = i.magic.setWidth 64 ∧ o.rsi = i.mbi.setWidth 64 ∧ o.rsp &&& 15 = 8 ∧
    o.returnSlot = (BitVec.ofNat 64 (x.layout.top-8), BitVec.ofNat 64 (x.layout.longEntry+42)) ∧
    (∀ n, BiosBoot.InImage x.boot n → BiosBoot.walkLow x.boot b (BitVec.ofNat 64 n) =
      some (BitVec.ofNat 64 n, BiosBoot.lowFlags (BitVec.ofNat 64 n))) ∧
    BiosBoot.walkLow x.boot b (i.mbi.setWidth 64) = some (i.mbi.setWidth 64, BiosBoot.lowFlags (i.mbi.setWidth 64)) := by
  let t := start x.layout cpu s i
  have pre := BiosPrologue.prologue_post x.layout cpu {s with a := i.magic, b := i.mbi, ip := 0}
  obtain ⟨_,_,di,si,_,c,_,pc,_⟩ := pre
  change t.di = i.magic at di
  change t.si = i.mbi at si
  have latch := root_latch x.layout (project t) c pc 64 (by decide)
  have mid := BiosPrologue.dispatch_post cpu (beforeDispatch x.layout cpu s i)
  obtain ⟨_,_,rdi,rsi,_,rip,_⟩ := mid
  have hd := rdi.trans di
  have hs := rsi.trans si
  change (afterDispatch x.layout cpu s i).di = i.magic at hd
  change (afterDispatch x.layout cpu s i).si = i.mbi at hs
  have hc : (beforeDispatch x.layout cpu s i).c = 64 := latch.1
  have hp : (beforeDispatch x.layout cpu s i).ip = 51 := by
    change (roots x.layout (project t) 64).pc = 51
    simpa only [ite_true, eq_self] using latch.2
  rw [hc,hp] at rip
  obtain ⟨pbytes,lbytes,gbytes,⟨mode,target,cr3,rd,rs,align,slot⟩,mapped,mbi⟩ :=
    BiosCertificate.handoff x ok (feature cpu) e ready i
  dsimp only; rw [hd,hs]; simp only [true_and]
  refine ⟨?_,?_,loop_bytes x ok,fun k => BiosLoopCode.counted_body_refines k x.layout,pbytes,lbytes,gbytes,?_,mode,target,cr3,rd,rs,align,slot,mapped,mbi⟩
  · rw [ok.2.2.1]; exact (BiosPrologue.prologue_bytes _).symm
  · rw [ok.2.2.1]; exact (BiosPrologue.dispatch_bytes _).symm
  · by_cases h : (cpu 0x80000001 64).d &&& 0x4000000 = 0 <;> simpa [afterDispatch, feature,h] using rip
end BiosStart
