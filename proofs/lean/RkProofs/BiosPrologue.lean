import RkProofs.BiosImage

/-! Restricted code32 operational model. Memory is the projection on aligned dword
slots of writable flat stack memory. CPUID is supported, leaf 0x80000001 is
available, and its four data registers are unconstrained outputs of `cpu`. -/
set_option maxRecDepth 16384
set_option maxHeartbeats 2500000
namespace BiosPrologue
open BiosImage
abbrev W := BitVec 32
structure Out where
  a : W
  b : W
  c : W
  d : W
structure State extends Out where
  di : W
  si : W
  sp : W
  ip : W
  iffEnabled : Bool
  df : Bool
  zf : Bool
  mem : W → W
inductive Op where
  | cli | cld | saveA | saveB | setSP (n : Nat) | clearC
  | pushDI | pushSI | setA (n : Nat) | cpuid | popSI | popDI | testD26 | jz49

def bytes : Op → List Nat
  | .cli => [0xfa] | .cld => [0xfc] | .saveA => [0x89,0xc7] | .saveB => [0x89,0xde]
  | .setSP n => [0xbc] ++ dword n | .clearC => [0x31,0xc9]
  | .pushDI => [0x57] | .pushSI => [0x56] | .setA n => [0xb8] ++ dword n
  | .cpuid => [0x0f,0xa2] | .popSI => [0x5e] | .popDI => [0x5f]
  | .testD26 => [0xf7,0xc2] ++ dword (2^26) | .jz49 => [0x74,0x31]

def prologue (l : Layout) : List Op := [.cli,.cld,.saveA,.saveB,.setSP l.top,.clearC]
def dispatch : List Op := [.pushDI,.pushSI,.setA 0x80000001,.cpuid,.popSI,.popDI,.testD26,.jz49]
theorem prologue_bytes (l : Layout) : (prologue l).flatMap bytes = (entry32 l).take 13 := by
  dsimp only [entry32, dword, List.cons_append, List.nil_append]
  rfl
theorem dispatch_bytes (l : Layout) : dispatch.flatMap bytes = ((entry32 l).drop 51).take 19 := by
  dsimp only [entry32, dword, List.cons_append, List.nil_append]
  rfl

def push (s : State) (x : W) : State := {s with sp := s.sp-4, mem := fun k => if k = s.sp-4 then x else s.mem k}
def step (cpu : W → W → Out) (s : State) (op : Op) : State :=
  let t := {s with ip := s.ip + BitVec.ofNat 32 (bytes op).length}
  match op with
  | .cli => {t with iffEnabled := false} | .cld => {t with df := false}
  | .saveA => {t with di := s.a} | .saveB => {t with si := s.b}
  | .setSP n => {t with sp := BitVec.ofNat 32 n} | .clearC => {t with c := 0, zf := true}
  | .pushDI => push t s.di | .pushSI => push t s.si
  | .setA n => {t with a := BitVec.ofNat 32 n} | .cpuid => {t with toOut := cpu s.a s.c}
  | .popSI => {t with si := s.mem s.sp, sp := s.sp+4}
  | .popDI => {t with di := s.mem s.sp, sp := s.sp+4}
  | .testD26 => {t with zf := decide (s.d &&& 0x4000000 = 0)}
  | .jz49 => {t with ip := if s.zf then t.ip + 49 else t.ip}

def exec (cpu : W → W → Out) (s : State) (ops : List Op) := ops.foldl (step cpu) s

theorem prologue_post (l : Layout) (cpu) (s : State) :
    let t := exec cpu s (prologue l)
    t.iffEnabled = false ∧ t.df = false ∧ t.di = s.a ∧ t.si = s.b ∧
    t.sp = BitVec.ofNat 32 l.top ∧ t.c = 0 ∧ t.zf = true ∧ t.ip = s.ip + 13 ∧ t.mem = s.mem := by
  dsimp [exec, prologue, step, bytes, dword, List.foldl]; simp [BitVec.add_assoc]

/-- IP at entry+51 reaches entry+70 for huge pages, entry+119 on fallback. -/
theorem dispatch_post (cpu) (s : State) :
    let r := cpu 0x80000001 s.c
    let t := exec cpu s dispatch
    t.toOut = r ∧ t.sp = s.sp ∧ t.di = s.di ∧ t.si = s.si ∧
    t.zf = decide (r.d &&& 0x4000000 = 0) ∧
    t.ip = (if r.d &&& 0x4000000 = 0 then s.ip+68 else s.ip+19) ∧
    t.mem (s.sp-4) = s.di ∧ t.mem (s.sp-8) = s.si ∧
    (∀ k, k ≠ s.sp-4 → k ≠ s.sp-8 → t.mem k = s.mem k) := by
  have h₁ : s.sp-4#32-4#32 = s.sp-8#32 := by rw [BitVec.sub_sub]; rfl
  have h₂ : s.sp-8#32+4#32 = s.sp-4#32 := by rw [← h₁, BitVec.sub_add_cancel]
  have h₃ : s.sp-4#32 ≠ s.sp-8#32 := by simp only [ne_eq, BitVec.sub_right_inj]; decide
  dsimp [exec, dispatch, step, push, bytes, dword, List.foldl]
  simp only [h₁, h₂, h₃, ite_false, ite_true, eq_self, true_and, decide_eq_true_eq]
  refine ⟨?_, ?_, ?_⟩
  · exact BitVec.sub_add_cancel ..
  · split <;> simp [BitVec.add_assoc]
  · intro k hk hl; simp [hk,hl]
end BiosPrologue
