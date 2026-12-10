import RkProofs.BiosStart
import RkProofs.BiosPath
import RkProofs.BiosTables
import RkProofs.BiosGdt

/-! Link the modeled BIOS phases through their observable machine state.
Entry-relative code32 PCs are offsets, while dword accesses and the code64 RIP
are linked addresses. Memory is the physical dword projection, not an x86
fault or cache model. -/
namespace BiosTrace
open BiosImage BiosPaging BiosLoopCode

/-- Project the *actual* pre-dispatch root iterations to the counted dword
memory transformer. The induction carries the registers/PC, rather than
seeding each root iteration with a postcondition. -/
theorem roots_mem (l : Layout) (s : Cpu) (hc : s.c = 0) (hp : s.pc = 13)
    (n : Nat) (hn : n ≤ 64) :
    (BiosStart.roots l s n).mem = countMem (Loop.root.advance l s) 0 s.mem n := by
  induction n with
  | zero => rfl
  | succ n ih =>
    let t := BiosStart.roots l s n
    obtain ⟨c,p⟩ := BiosStart.root_latch l s hc hp n (by omega)
    rw [ite_eq_right (by omega)] at p
    change t.pc = 13 at p
    change t.c = asW n at c
    have st := (root_step l t).2.2
    rw [← p] at st
    change (exec (rootBody l) t).mem = _ at st
    rw [c] at st
    change (exec (rootBody l) t).mem = Loop.root.advance l s (0+n) _
    rw [Nat.zero_add, body_write, ← ih (by omega)]
    exact st

/-- Recover a physical-memory snapshot before CPUID from the loader state. -/
theorem before_mem (l : Layout) (cpu : BiosStart.CpuFn)
    (s : BiosPrologue.State) (i : BiosHandoff.Input) :
    let t := BiosStart.start l cpu s i
    (BiosStart.beforeDispatch l cpu s i).mem = countMem (Loop.root.advance l (BiosStart.project t)) 0 s.mem 64 := by
  let t := BiosStart.start l cpu s i
  let r := BiosStart.project t
  obtain ⟨_,_,_,_,_,hc,_,hp,hm⟩ := BiosPrologue.prologue_post l cpu {s with a := i.magic, b := i.mbi, ip := 0}
  change t.mem = s.mem at hm
  change (BiosStart.roots l r 64).mem = _
  rw [roots_mem l r hc hp 64 (by decide)]
  exact congrArg (fun m => countMem (Loop.root.advance l r) 0 m 64) hm

/-- All three table arrays survive CPUID stack saves. -/
theorem after_ready (l : Layout) (ok : layoutOK l) (cpu : BiosStart.CpuFn)
    (s : BiosPrologue.State) (i : BiosHandoff.Input) (z : BiosTables.ZeroTables l s.mem) :
    BiosTables.RootReady l (BiosStart.afterDispatch l cpu s i).mem := by
  let t := BiosStart.start l cpu s i
  have before : BiosTables.RootReady l (BiosStart.beforeDispatch l cpu s i).mem := by
    rw [before_mem]; exact BiosTables.root_ready l ok (BiosStart.project t) s.mem z
  apply BiosTables.after_pushes l ok _ _ before
  let mid := BiosStart.beforeDispatch l cpu s i
  have sp : mid.sp = asW l.top :=
    (BiosPrologue.prologue_post l cpu {s with a := i.magic, b := i.mbi, ip := 0}).2.2.2.2.1
  have frame := (BiosPrologue.dispatch_post cpu mid).2.2.2.2.2.2.2.2
  rw [sp] at frame; exact frame

/-- Characterization of *one* physical memory, including unused slots. -/
def Tables (l : Layout) (b : Bool) (m : Memory) : Prop :=
  (∀ j, j < 512 → slot l.pml4 m j = BiosPaging.root (asW l.pdpt) j) ∧
    (if b then ∀ j, j < 32768 → slot l.pdpt m j = hugeTable j
     else (∀ j, j < 32768 → slot l.pdpt m j = fallbackNext (asW l.pds) j) ∧
          (∀ j, j < 2048 → slot l.pds m j = largeTable j))

theorem branch_tables (l : Layout) (ok : layoutOK l) (b : Bool) (s : Cpu)
    (hp : s.pc = if b then 70 else 119) (ready : BiosTables.RootReady l s.mem) :
    Tables l b (BiosPath.selected l b s).mem := by
  rw [BiosPath.selected_mem l b s hp]
  cases b with
  | false => exact BiosTables.fallback_final l ok s s s s.mem ready
  | true =>
    have eq : BiosPath.selectedMemory l true s = BiosTables.hugeMem l s s s.mem := by
      let m := BiosPath.tableMem .huge l s s.mem
      symm
      exact (huge_mmio_step l {s with mem := m}).2
    rw [eq]; exact BiosTables.huge_final l ok s s s.mem ready

/-- GDT facts are read from the extracted load image, not supplied by hardware. -/
def GdtOK (x : BiosCertificate.Elf) : Prop :=
  x.layout.gdtr = x.layout.gdt + 24 ∧ BiosGdt.pointer x.gdt 24 = some ⟨23,x.layout.gdt⟩ ∧
  BiosGdt.descriptor x.gdt 23 0 = some ⟨0⟩ ∧
  (∃ d, BiosGdt.descriptor x.gdt 23 8 = some d ∧ BiosGdt.longCode d) ∧
  (∃ d, BiosGdt.descriptor x.gdt 23 16 = some d ∧ BiosGdt.writableData d)

theorem gdt_ok (x : BiosCertificate.Elf) (ok : x.Valid) : GdtOK x := by
  unfold GdtOK; rw [ok.2.2.2.2]; exact BiosGdt.valid _ ok.1

/-- The six fields concern the external machine. In particular the descriptor
access assumption only concerns *physical* accessibility of the loaded bytes
(including any CPU accessed-bit write), not the descriptors' values. -/
structure Hardware where
  legacyEntry : Bool
  writableScratchAndStableImage : Bool
  legalControls : Bool
  usablePhysicalAddresses : Bool
  readableWritableGdt : Bool
  writableStackExecutableTarget : Bool

def Hardware.Ready (h : Hardware) : Prop := h.legacyEntry ∧ h.writableScratchAndStableImage ∧
  h.legalControls ∧ h.usablePhysicalAddresses ∧ h.readableWritableGdt ∧ h.writableStackExecutableTarget

/-- Diagnostic projection on the live CPU after CPUID and the selected page
constructor. The table code projection contains no EDI/ESI-writing opcode. -/
def joined (x : BiosCertificate.Elf) (cpu : BiosStart.CpuFn) (s : BiosPrologue.State)
    (i : BiosHandoff.Input) :=
  BiosPath.selected x.layout (BiosStart.feature cpu) (BiosStart.project (BiosStart.afterDispatch x.layout cpu s i))

/-- Conditions consumed at the control-mode join. This composes verified
byte schedules and their restricted semantics; it does not decode arbitrary
instructions, simulate exceptions, or prove firmware faithfully loads the ELF. -/
noncomputable def finish (x : BiosCertificate.Elf) (j : Cpu) (maps : Prop)
    (h : Hardware) (args : BiosHandoff.Input) : Option BiosModeCode.Cpu := by
  classical
  exact if j.pc = 210 ∧ maps ∧ GdtOK x ∧ h.Ready then some (BiosModeCode.execute x.layout args) else none

def Abi (x : BiosCertificate.Elf) (i : BiosHandoff.Input) (o : BiosModeCode.Cpu) : Prop :=
  o.mode = .long64 ∧ o.rip = BitVec.ofNat 64 x.layout.main ∧ o.cr3 = asW x.layout.pml4 ∧
  o.cs = 8 ∧ o.ds = 16 ∧ o.es = 16 ∧ o.ss = 16 ∧ o.fs = 0 ∧ o.gs = 0 ∧
  o.rdi = i.magic.setWidth 64 ∧ o.rsi = i.mbi.setWidth 64 ∧ o.rsp &&& 15 = 8 ∧
  o.rsp = BitVec.ofNat 64 (x.layout.top-8) ∧
  o.returnSlot = (o.rsp, BitVec.ofNat 64 (x.layout.longEntry+42))

private theorem abi_ok (x : BiosCertificate.Elf) (ok : x.Valid) (i : BiosHandoff.Input) :
    Abi x i (BiosModeCode.execute x.layout i) := by
  let p : BiosHandoff.Platform := ⟨true,true,true,true,true,true⟩
  have e := BiosModeCode.agreement x.layout ok.1 p i rfl rfl rfl rfl rfl rfl
  rw [BiosHandoff.handoff p _ rfl rfl rfl rfl rfl rfl] at e
  have eq := (Option.some.inj e).symm
  unfold Abi
  generalize ho : BiosModeCode.execute x.layout i = o at *
  cases o with
  | mk out eax ecx edx ax gdtr =>
    change out = _ at eq
    subst out
    exact ⟨rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl,rfl,BiosHandoff.align_call _, BiosBoot.return_slot x.boot ok.2.1, rfl⟩

/-- Pointer-following physical RAM walk of the low canonical range. Each
nonleaf is required to be a low 4GiB table pointer with flags exactly P|RW.
This is the instruction model's initial table image, before CPU A/D updates. -/
def nextBase (e : Entry) : Option Nat :=
  if e.2 = 0 ∧ e.1.toNat % 4096 = 3 then some (e.1.toNat / 4096 * 4096) else none

def decodeLeaf (e : Entry) (a mask : Q) : Option (Q × Q) :=
  let f := word e &&& 4095
  if f = 0x83 ∨ f = 0x9b then some ((word e &&& ~~~mask) + (a &&& mask), f) else none

def physWalk (rootAddr : Nat) (m : Memory) (a : Q) : Option (Q × Q) := do
  let d ← nextBase (slot rootAddr m (a.toNat / 2^39 % 512))
  let e := slot d m (a.toNat / 2^30 % 512)
  if e.1.toNat % 256 ≥ 128 then decodeLeaf e a 0x3fffffff else do
    let p ← nextBase e
    decodeLeaf (slot p m (a.toNat / 2^21 % 512)) a 0x1fffff

private theorem nextBase_ptr (base i : Nat) (ha : base % 4096 = 0)
    (hf : base+i*4096+3 < 2^32) :
    nextBase (ptr (asW base) (asW i),0) = some (base+i*4096) ∧
    (ptr (asW base) (asW i)).toNat % 256 < 128 := by
  have al : asW base &&& 4095 = 0 := by unfold asW; boot_bv
  have eq := pointer_exact (asW base) (asW i) al (by unfold asW; boot_bv)
  have hb : (asW base).toNat = base := by simp [asW]; omega
  have hi : (asW i).toNat = i := by simp [asW]; omega
  rw [hb, hi] at eq
  simp only [nextBase, eq, eq_self, true_and, ite_eq_left (show (base+i*4096+3)%4096=3 by omega), Option.some.injEq]
  constructor <;> omega

private theorem slot_flat (base k j : Nat) (m : Memory) :
    slot (base+k*4096) m j = slot base m (k*512+j) := by
  have eq (u v : Nat) (hu : u+8*j = v+8*(k*512+j)) : addr u (asW j) = addr v (asW (k*512+j)) := by
    apply BitVec.eq_of_toNat_eq
    change (u%2^32 + j%2^32*8%2^32)%2^32 = (v%2^32+(k*512+j)%2^32*8%2^32)%2^32
    omega
  unfold slot; rw [eq _ base (by omega),eq _ (base+4) (by omega)]

/-- The walk chooses its page size from the actual PS bit, not from `b`. -/
theorem walk_tables (l : Layout) (ok : layoutOK l) (b : Bool) (m : Memory)
    (t : Tables l b m) (a : Q) (lo : a < 0x100000000) :
    physWalk l.pml4 m a = some (a, BiosBoot.lowFlags a) := by
  have lay := ok; simp only [layoutOK, Bool.and_eq_true, decide_eq_true_eq] at lay
  have low : a.toNat < 2^32 := lo
  let k := a.toNat/2^30%512
  let j := a.toNat/2^21%512
  have hk : k < 4 := by dsimp [k]; omega
  have hj : j < 512 := Nat.mod_lt _ (by decide)
  have r := t.1 0 (by decide)
  rw [root_post,ite_eq_left (by decide)] at r
  have pr := (nextBase_ptr l.pdpt 0 (by omega) (by omega)).1
  have rootBase : nextBase (slot l.pml4 m (a.toNat/2^39%512)) = some l.pdpt := by
    rw [show a.toNat/2^39%512 = 0 by omega, r]; exact pr
  rw [physWalk,rootBase]
  change (if (slot l.pdpt m k).1.toNat % 256 ≥ 128 then _ else _) = _
  cases b with
  | true =>
    have e := t.2 k (by omega)
    rw [e]
    have idx : (hugeIndex a).toNat = k := by dsimp [hugeIndex,k]; boot_bv
    have walk := huge_table_walk a (by change a.toNat < 2^45; omega)
    dsimp only at walk; rw [idx] at walk
    have ⟨v,f⟩ := walk
    simp only [lo, and_true] at f
    have bitLemma (e : Entry) (h : word e &&& 4095 = 0x9b ∨ word e &&& 4095 = 0x83) : e.1.toNat%256 ≥ 128 := by
      cases e with | mk x y => rcases h with h|h <;> unfold word at h <;> boot_bv
    have bit := bitLemma (hugeTable k) (by rw [f]; split <;> simp)
    rw [ite_eq_left bit]; unfold decodeLeaf; rw [v,f]; unfold BiosBoot.lowFlags
    split <;> rfl
  | false =>
    obtain ⟨nex,leaf⟩ := t.2
    rw [nex k (by omega),fallback_next_post,ite_eq_left hk]
    obtain ⟨base,bit⟩ := nextBase_ptr l.pds k (by omega) (by omega)
    rw [ite_eq_right (Nat.not_le_of_lt bit),base]
    change decodeLeaf (slot (l.pds+k*4096) m j) _ _ = _
    rw [slot_flat,leaf _ (by omega)]
    have idx : (largeIndex a).toNat = k*512+j := by dsimp [largeIndex,k,j]; boot_bv
    have ⟨v,f⟩ := large_table_walk a lo
    rw [idx] at v f
    unfold decodeLeaf; rw [v,f]
    unfold BiosBoot.lowFlags
    split <;> rfl

def Mapped (l : Layout) (m : Memory) : Prop := ∀ a : Q, a < 0x100000000 →
  physWalk l.pml4 m a = some (a,BiosBoot.lowFlags a)

/-- The successful boot trace up to the first instruction of `bios_main`.
Only the loader's *initial* BSS zero-fill is assumed. The root loop, CPUID
pushes and pops, selected branch and physical walk use the same memory. The
far jump and CALL consume the linked byte schedules. External hardware facts
are not inferred from an ELF certificate. The model stops before Rust reads
or validates the MBI, and does not model asynchronous events or cache state. -/
theorem handoff (x : BiosCertificate.Elf) (ok : x.Valid) (cpu : BiosStart.CpuFn)
    (s : BiosPrologue.State) (i : BiosHandoff.Input) (zero : BiosTables.ZeroTables x.layout s.mem)
    (h : Hardware) (ready : h.Ready) :
    let t := BiosStart.afterDispatch x.layout cpu s i
    let b := BiosStart.feature cpu
    let j := joined x cpu s i
    t.ip = (if b then 70 else 119) ∧ j.pc = 210 ∧
    Tables x.layout b j.mem ∧ Mapped x.layout j.mem ∧ GdtOK x ∧
    x.code32.drop 210 = (BiosModeCode.protectedOps x.layout).flatMap BiosModeCode.encode ∧
    x.code64 = (BiosModeCode.longOps x.layout).flatMap BiosModeCode.encode ++ [0xf4,0xeb,0xfd] ∧
    ∃ o, finish x j (Mapped x.layout j.mem) h {i with magic := t.di, mbi := t.si} = some o ∧ Abi x i o := by
  classical
  let t := BiosStart.afterDispatch x.layout cpu s i
  let b := BiosStart.feature cpu
  let j := joined x cpu s i
  let e : BiosBoot.Environment := ⟨h.legacyEntry,h.writableScratchAndStableImage,h.legalControls,
    h.usablePhysicalAddresses,h.readableWritableGdt,h.writableStackExecutableTarget⟩
  obtain ⟨_,_,_,_,pb,lb,_,di,si,ip,_⟩ := BiosStart.handoff x ok cpu s e ready i
  change t.ip = (if b then 70 else 119) at ip
  have pc := BiosPath.selected_exit x.layout b (BiosStart.project t) ip
  have tab : Tables x.layout b j.mem := branch_tables x.layout ok.1 b (BiosStart.project t) ip
    (after_ready x.layout ok.1 cpu s i zero)
  have mapped : Mapped x.layout j.mem := walk_tables _ ok.1 b _ tab
  have g := gdt_ok x ok
  refine ⟨ip,pc,tab,mapped,g,pb,lb,_, ?_, abi_ok x ok i⟩
  change finish x j _ h {i with magic := t.di, mbi := t.si} = _
  change t.di = i.magic at di; change t.si = i.mbi at si
  change j.pc = 210 at pc
  rw [di,si]; unfold finish; rw [ite_eq_left ⟨pc,mapped,g,ready⟩]

end BiosTrace
