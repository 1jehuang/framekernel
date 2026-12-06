import RkProofs.BiosImage
import RkProofs.BiosHandoff

/-! Restricted successful-path instruction semantics. Starts at the join of the
paging loops, with the saved ABI words restored and CLI/CLD already executed.
Platform premises are those of `BiosHandoff`; no decoder or fault model. The
CPL0 descriptor checks are abstract. The HLT loop after CALL is not executed. -/
namespace BiosModeCode
open BiosImage BiosHandoff

inductive Op where
  | eaxImm (v : Nat) | toCr3 | fromCr4 | or20 | orImm (v : Nat) | toCr4
  | ecxImm (v : Nat) | rdmsr | wrmsr | fromCr0 | clearEM | toCr0
  | lgdt (addr : Nat) | jump8 (addr : Nat)
  | ax16 | ds | es | ss | axZero | fs | gs
  | leaRsp (disp : Nat) | alignRsp | edi | esi | call (disp : Nat)

def encode : Op → List Nat
  | .eaxImm v => [0xb8] ++ dword v
  | .toCr3 => [15,34,0xd8]
  | .fromCr4 => [15,32,0xe0]
  | .or20 => [0x83,0xc8,0x20]
  | .orImm v => [13] ++ dword v
  | .toCr4 => [15,34,0xe0]
  | .ecxImm v => [0xb9] ++ dword v
  | .rdmsr => [15,50]
  | .wrmsr => [15,48]
  | .fromCr0 => [15,32,0xc0]
  | .clearEM => [0x83,0xe0,0xfb]
  | .toCr0 => [15,34,0xc0]
  | .lgdt v => [15,1,0x15] ++ dword v
  | .jump8 v => [0xea] ++ dword v ++ [8,0]
  | .ax16 => [0x66,0xb8,16,0]
  | .ds => [0x66,0x8e,0xd8]
  | .es => [0x66,0x8e,0xc0]
  | .ss => [0x66,0x8e,0xd0]
  | .axZero => [0x66,0x31,0xc0]
  | .fs => [0x66,0x8e,0xe0]
  | .gs => [0x66,0x8e,0xe8]
  | .leaRsp d => [0x48,0x8d,0x25] ++ dword d
  | .alignRsp => [0x48,0x83,0xe4,0xf0]
  | .edi => [0x89,0xff]
  | .esi => [0x89,0xf6]
  | .call d => [0xe8] ++ dword d

def protectedOps (l : Layout) : List Op := [.eaxImm l.pml4,.toCr3,.fromCr4,.or20,
  .orImm 0x600,.toCr4,.ecxImm 0xc0000080,.rdmsr,.orImm 0x900,.wrmsr,.fromCr0,
  .clearEM,.orImm 0x80010003,.toCr0,.lgdt l.gdtr,.jump8 l.longEntry]
def longOps (l : Layout) : List Op := [.ax16,.ds,.es,.ss,.axZero,.fs,.gs,
  .leaRsp (l.top-(l.longEntry+29)),.alignRsp,.edi,.esi,.call (l.main-(l.longEntry+42))]

private theorem discard (p s : List Nat) (h : p.length = 210) :
    (p ++ s).drop 210 = s := h ▸ List.drop_append_length

set_option maxRecDepth 4096 in
theorem protected_bytes (l : Layout) : (entry32 l).drop 210 = (protectedOps l).flatMap encode := by
  unfold entry32
  -- Right-associate just the suffix before using the length of the skipped bytes.
  iterate 14 rw [List.append_assoc]
  apply Eq.trans (discard _ _ (by simp only [List.length_append, dword, List.length_cons, List.length_nil]))
  rfl
theorem long_bytes (l : Layout) : entry64 l = (longOps l).flatMap encode ++ [0xf4,0xeb,0xfd] := by rfl

structure Cpu extends Output where
  (eax ecx edx : W)
  (ax gdtr : Nat)

/-- Only state observable before the first overwrite matters at the join. -/
def start (i : Input) : Cpu :=
  ⟨⟨.protected32,0,0,i.cr4,i.cr0,i.eferLo,i.eferHi,0,0,0,0,0,0,false,false,
     i.diHi ++ i.magic,i.siHi ++ i.mbi,0,(0,0)⟩,0,0,0,0,0⟩

/-- `rip` counts bytes in the 64-bit block, starting at the far-jump target.
Before the jump, sequential protected-mode PCs are not observed. -/
def step (s : Cpu) (o : Op) : Cpu :=
  let next := s.rip + BitVec.ofNat 64 (encode o).length
  let t := {s with rip := next}
  match o with
  | .eaxImm n => {s with eax := BitVec.ofNat 32 n}
  | .toCr3 => {s with cr3 := s.eax}
  | .fromCr4 => {s with eax := s.cr4}
  | .or20 => {s with eax := s.eax ||| 32}
  | .orImm n => {s with eax := s.eax ||| BitVec.ofNat 32 n}
  | .toCr4 => {s with cr4 := s.eax}
  | .ecxImm n => {s with ecx := BitVec.ofNat 32 n}
  | .rdmsr => if s.ecx == 0xc0000080 then {s with eax := s.eferLo, edx := s.eferHi} else s
  | .wrmsr => if s.ecx == 0xc0000080 then {s with eferLo := s.eax, eferHi := s.edx} else s
  | .fromCr0 => {s with eax := s.cr0}
  | .clearEM => {s with eax := s.eax &&& 0xfffffffb}
  | .toCr0 => {s with cr0 := s.eax, mode := if (s.eax &&& 0x80000001 = 0x80000001 ∧
      s.cr4 &&& 32 = 32 ∧ s.eferLo &&& 256 = 256) then .compat32 else .protected32}
  | .lgdt n => {s with gdtr := n}
  | .jump8 n => {s with cs := 8, rip := BitVec.ofNat 64 n, mode := if s.mode == .compat32 then .long64 else s.mode}
  | .ax16 => {t with ax := 16}
  | .ds => {t with ds := s.ax}
  | .es => {t with es := s.ax}
  | .ss => {t with ss := s.ax}
  | .axZero => {t with ax := 0}
  | .fs => {t with fs := s.ax}
  | .gs => {t with gs := s.ax}
  | .leaRsp d => {t with rsp := next + BitVec.ofNat 64 d}
  | .alignRsp => {t with rsp := s.rsp &&& 0xfffffffffffffff0}
  | .edi => {t with rdi := (s.rdi.setWidth 32).setWidth 64}
  | .esi => {t with rsi := (s.rsi.setWidth 32).setWidth 64}
  | .call d => {t with rip := next + BitVec.ofNat 64 d, rsp := s.rsp - 8, returnSlot := (s.rsp - 8,next)}

/-- Link the abstract inputs to their encoded symbols and next-PC address. -/
def linked (l : Layout) (i : Input) : Input :=
  { i with root := BitVec.ofNat 32 l.pml4, stack := BitVec.ofNat 64 l.top, biosMain := BitVec.ofNat 64 l.main, retAddr := BitVec.ofNat 64 (l.longEntry+42) }

def execute (l : Layout) (i : Input) :=
  (longOps l).foldl step ((protectedOps l).foldl step (start i))

set_option maxHeartbeats 1000000 in
theorem agreement (l : Layout) (ok : layoutOK l) (p : Platform) (i : Input)
    (h₁ : p.legacyEntry) (h₂ : p.setupMemory) (h₃ : p.legalControls)
    (h₄ : p.translations) (h₅ : p.descriptors) (h₆ : p.callMemory) :
    run p (linked l i) = some (execute l i).toOutput := by
  rw [handoff p _ h₁ h₂ h₃ h₄ h₅ h₆]
  obtain ⟨a,b,c⟩ := activates i.cr0 i.cr4 i.eferLo
  simp only [layoutOK, Bool.and_eq_true, decide_eq_true_eq] at ok
  have ht : l.longEntry+29+(l.top-(l.longEntry+29)) = l.top := by omega
  have hm : l.longEntry+42+(l.main-(l.longEntry+42)) = l.main := by omega
  simp [execute, protectedOps, longOps, List.foldl, start, step, linked, encode, dword,
    normalize, BitVec.add_assoc]
  refine ⟨fun h => False.elim (h a b c), ?_, ?_, BitVec.ofNat_add _ _⟩
  · simpa only [BitVec.ofNat_add, BitVec.add_assoc] using congrArg (BitVec.ofNat 64) hm.symm
  · apply congrArg (fun v : Q => v &&& 0xfffffffffffffff0)
    simpa only [BitVec.ofNat_add, BitVec.add_assoc] using congrArg (BitVec.ofNat 64) ht.symm

end BiosModeCode
