import RkProofs.BiosImage
import RkProofs.BiosPaging

/-! Restricted code32 instruction semantics for basic blocks. Registers, effective
addresses, EIP, stores and arithmetic are dwords. PC is relative to `entry`.
The CPUID result is a hardware input. These encoding witnesses are not a general
x86 decoder. Memory is viewed at aligned dwords, as used by the boot tables. -/
namespace BiosLoopCode
set_option maxRecDepth 8000
open BiosImage
open BiosPaging (W asW ptr huge large mmio)

inductive Op where
  | movAC | movDC | shlA (n : Nat) | shrD (n : Nat) | addA (n : Nat)
  | orA8 (n : Nat) | orA32 (n : Nat)
  | putA (base : Nat) | putD (base : Nat) | zeroAt (base : Nat)
  | mark (indexed : Bool) (base : Nat) | incC | cmp8 (n : Nat) | cmp32 (n : Nat)
  | jne (disp : UInt8) | je (disp : UInt8) | jmp (disp : UInt8)
  | testD | zeroC | setC (n : Nat)

def enc : Op → List Nat
  | .movAC => [0x89,0xc8] | .movDC => [0x89,0xca]
  | .shlA n => [0xc1,0xe0,n] | .shrD n => [0xc1,0xea,n]
  | .addA n => [0x81,0xc0] ++ dword n | .orA8 n => [0x83,0xc8,n]
  | .orA32 n => [0x0d] ++ dword n
  | .putA b => [0x89,4,0xcd] ++ dword b | .putD b => [0x89,0x14,0xcd] ++ dword b
  | .zeroAt b => [0xc7,4,0xcd] ++ dword b ++ dword 0
  | .mark true b => [0x83,0x0c,0xcd] ++ dword b ++ [0x18]
  | .mark false b => [0x83,0x0d] ++ dword b ++ [0x18]
  | .incC => [0x41] | .cmp8 n => [0x83,0xf9,n] | .cmp32 n => [0x81,0xf9] ++ dword n
  | .jne d => [0x75,d.toNat] | .je d => [0x74,d.toNat] | .jmp d => [0xeb,d.toNat]
  | .testD => [0xf7,0xc2] ++ dword (2^26) | .zeroC => [0x31,0xc9]
  | .setC n => [0xb9] ++ dword n

abbrev Memory := W → W
def put (m : Memory) (a v : W) : Memory := fun j => if j = a then v else m j
structure Cpu where
  a : W
  c : W
  d : W
  z : Bool
  pc : W
  mem : Memory

def addr (b : Nat) (i : W) := asW b + i * 8

def step (s : Cpu) (op : Op) : Cpu :=
  let next := s.pc + asW (enc op).length
  let t := { s with pc := next }
  let rel := fun (d : UInt8) => next + d.toBitVec.signExtend 32
  match op with
  | .movAC => {t with a := s.c} | .movDC => {t with d := s.c}
  | .shlA n => {t with a := s.a <<< (n % 32)} | .shrD n => {t with d := s.d >>> (n % 32)}
  | .addA n => {t with a := s.a + asW n}
  | .orA8 n => {t with a := s.a ||| (BitVec.ofNat 8 n).signExtend 32}
  | .orA32 n => {t with a := s.a ||| asW n}
  | .putA b => {t with mem := put s.mem (addr b s.c) s.a}
  | .putD b => {t with mem := put s.mem (addr b s.c) s.d}
  | .zeroAt b => {t with mem := put s.mem (addr b s.c) 0}
  | .mark idx b => let a := if idx then addr b s.c else asW b
                   {t with mem := put s.mem a (s.mem a ||| 0x18)}
  | .incC => {t with c := s.c + 1} | .zeroC => {t with c := 0, z := true}
  | .setC n => {t with c := asW n}
  | .cmp8 n => {t with z := s.c == (BitVec.ofNat 8 n).signExtend 32}
  | .cmp32 n => {t with z := s.c == asW n}
  | .jne d => {t with pc := if s.z then next else rel d}
  | .je d => {t with pc := if s.z then rel d else next}
  | .jmp d => {t with pc := rel d}
  | .testD => {t with z := (s.d &&& (1 <<< 26)) == 0}

-- Straight-line blocks end at the first transfer of control. Only ZF at a
-- conditional branch is live; it is always set by the immediately prior op.
def exec (ops : List Op) (s : Cpu) := ops.foldl step s

def rootBody (l : Layout) : List Op := [.movAC,.shlA 12,.addA l.pdpt,.orA8 3,
  .putA l.pml4,.zeroAt (l.pml4+4),.incC,.cmp8 64,.jne 0xda]
def leaf (b left right limit : Nat) : List Op := [.movAC,.shlA left,.orA32 0x83,
  .movDC,.shrD right,.putA b,.putD (b+4),.incC,.cmp32 limit,.jne 0xda]
def hugeBody (l : Layout) := leaf l.pdpt 30 2 32768
def largeBody (l : Layout) := leaf l.pds 21 11 2048
def fallbackBody (l : Layout) : List Op := [.movAC,.shlA 12,.addA l.pds,.orA8 3,
  .putA l.pdpt,.incC,.cmp8 4,.jne 0xe5]
def mmioBody (l : Layout) : List Op := [.mark true l.pds,.incC,.cmp32 2048,.jne 0xef]
def hugeMark (l : Layout) : List Op := [.mark false (l.pdpt+3*8),.jmp 0x5b]
def dispatch : List Op := [.testD,.je 0x31]

def sliceEq (l : Layout) (atPc : Nat) (ops : List Op) :=
  let bytes := ops.flatMap enc
  ((entry32 l).drop atPc).take bytes.length = bytes

set_option maxHeartbeats 2000000
theorem slice_11 (l : Layout) : sliceEq l 11 [.zeroC] := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_13 (l : Layout) : sliceEq l 13 (rootBody l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_62 (l : Layout) : sliceEq l 62 dispatch := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_70 (l : Layout) : sliceEq l 70 [.zeroC] := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_72 (l : Layout) : sliceEq l 72 (hugeBody l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_110 (l : Layout) : sliceEq l 110 (hugeMark l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_119 (l : Layout) : sliceEq l 119 [.zeroC] := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_121 (l : Layout) : sliceEq l 121 (fallbackBody l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_148 (l : Layout) : sliceEq l 148 [.zeroC] := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_150 (l : Layout) : sliceEq l 150 (largeBody l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_188 (l : Layout) : sliceEq l 188 [.setC 1536] := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem slice_193 (l : Layout) : sliceEq l 193 (mmioBody l) := by
  dsimp only [sliceEq, entry32, dword, List.cons_append, List.nil_append]
  rfl

theorem image_slices (l : Layout) : sliceEq l 11 [.zeroC] ∧ sliceEq l 13 (rootBody l) ∧
    sliceEq l 62 dispatch ∧ sliceEq l 70 [.zeroC] ∧ sliceEq l 72 (hugeBody l) ∧
    sliceEq l 110 (hugeMark l) ∧ sliceEq l 119 [.zeroC] ∧ sliceEq l 121 (fallbackBody l) ∧
    sliceEq l 148 [.zeroC] ∧ sliceEq l 150 (largeBody l) ∧ sliceEq l 188 [.setC 1536] ∧
    sliceEq l 193 (mmioBody l) :=
  ⟨slice_11 l, slice_13 l, slice_62 l, slice_70 l, slice_72 l, slice_110 l, slice_119 l, slice_121 l, slice_148 l, slice_150 l, slice_188 l, slice_193 l⟩

/-- One iteration, including next EIP and the entire dword memory post-state. -/
def post (ops : List Op) (s : Cpu) (header exitPc : W) (limit : W) (m : Memory) :=
  let t := exec ops {s with pc := header}
  t.c = s.c + 1 ∧ t.pc = (if s.c + 1 == limit then exitPc else header) ∧ t.mem = m

local macro "block_step" : tactic => `(tactic|
  (dsimp only [post, exec, rootBody, fallbackBody, hugeBody, largeBody, leaf, mmioBody,
      hugeMark, List.foldl_cons, List.foldl_nil, step, enc, dword, List.cons_append,
      List.nil_append, List.length_cons, List.length_nil]
   repeat' constructor))

theorem root_step (l : Layout) (s : Cpu) : post (rootBody l) s 13 51 64
    (put (put s.mem (addr l.pml4 s.c) (ptr (asW l.pdpt) s.c)) (addr (l.pml4+4) s.c) 0) := by
  unfold ptr; rw [BitVec.add_comm (asW l.pdpt)]; block_step

theorem fallback_step (l : Layout) (s : Cpu) : post (fallbackBody l) s 121 148 4
    (put s.mem (addr l.pdpt s.c) (ptr (asW l.pds) s.c)) := by
  unfold ptr; rw [BitVec.add_comm (asW l.pds)]; block_step

theorem huge_step (l : Layout) (s : Cpu) : post (hugeBody l) s 72 110 32768
    (put (put s.mem (addr l.pdpt s.c) (huge s.c).1) (addr (l.pdpt+4) s.c) (huge s.c).2) := by
  block_step

theorem large_step (l : Layout) (s : Cpu) : post (largeBody l) s 150 188 2048
    (put (put s.mem (addr l.pds s.c) (large s.c).1) (addr (l.pds+4) s.c) (large s.c).2) := by
  block_step

theorem mmio_step (l : Layout) (s : Cpu) : let a := addr l.pds s.c
    post (mmioBody l) s 193 210 2048 (put s.mem a (mmio (s.mem a, s.mem (a+4))).1) := by
  block_step

theorem huge_mmio_step (l : Layout) (s : Cpu) : let a := asW (l.pdpt+3*8)
    let t := exec (hugeMark l) {s with pc := 110}
    t.pc = 210 ∧ t.mem = put s.mem a (mmio (s.mem a, s.mem (a+4))).1 := by
  block_step

theorem dispatch_target (s : Cpu) : (exec dispatch {s with pc := 62}).pc =
    (if (s.d &&& (1 <<< 26)) == 0 then 119 else 70) := rfl

/-- Project physical dword memory to the array used in the paging specification. -/
def slot (b : Nat) (m : Memory) (i : Nat) : BiosPaging.Entry :=
  (m (addr b (asW i)), m (addr (b+4) (asW i)))

inductive Write where
  | pair (lo hi : W)
  | low (lo : W)

def Write.entry (w : Write) (old : BiosPaging.Entry) : BiosPaging.Entry :=
  match w with | .pair lo hi => (lo,hi) | .low lo => (lo,old.2)

def Write.apply (w : Write) (b i : Nat) (m : Memory) : Memory :=
  let mlo := fun lo => put m (addr b (asW i)) lo
  match w with | .pair lo hi => put (mlo lo) (addr (b+4) (asW i)) hi | .low lo => mlo lo

private theorem lane_sep (b i j : W) : b + i*8 ≠ (b+4) + j*8 := by
  intro h
  rw [BitVec.add_assoc, BitVec.add_right_inj] at h
  have hn := congrArg BitVec.toNat h
  simp only [BitVec.toNat_mul, BitVec.toNat_add] at hn
  change i.toNat * 8 % 4294967296 = (4 + j.toNat * 8 % 4294967296) % 4294967296 at hn
  omega
private theorem addr_inj (b i j : W) (hi : i < 0x20000000) (hj : j < 0x20000000) :
    b + i*8 = b + j*8 → i = j := by
  intro h
  rw [BitVec.add_right_inj] at h
  have hn := congrArg BitVec.toNat h
  change i.toNat * 8 % 4294967296 = j.toNat * 8 % 4294967296 at hn
  change i.toNat < 536870912 at hi
  change j.toNat < 536870912 at hj
  apply BitVec.eq_of_toNat_eq; omega

/-- Distinct slots do not alias within one 32-bit address-space worth of entries,
including when the base is not zero. A low-only write leaves its high half intact. -/
theorem slot_apply (w : Write) (b i j : Nat) (m : Memory) (hi : i < 2^29) (hj : j < 2^29) :
    slot b (w.apply b i m) j = if j = i then w.entry (slot b m j) else slot b m j := by
  have base4 : asW (b+4) = asW b + 4 := by simp [BiosPaging.asW, BitVec.ofNat_add]
  have cross : addr b (asW j) ≠ addr (b+4) (asW i) := by
    unfold addr; rw [base4]; exact lane_sep _ _ _
  have cross' : addr (b+4) (asW j) ≠ addr b (asW i) := by
    unfold addr; rw [base4]; exact Ne.symm (lane_sep _ _ _)
  by_cases h : j = i
  · subst j; cases w <;> simp [slot, Write.apply, Write.entry, put, cross, cross']
  · have small (k : Nat) (hk : k < 2^29) : (asW k).toNat = k := by
      simp [BiosPaging.asW, Nat.mod_eq_of_lt (show k < 2^32 by omega)]
    have neq (v : Nat) : addr v (asW j) ≠ addr v (asW i) := by
      intro e; apply h
      have wi : asW i < 0x20000000 := by change (asW i).toNat < 2^29; rwa [small i hi]
      have wj : asW j < 0x20000000 := by change (asW j).toNat < 2^29; rwa [small j hj]
      have samen := congrArg BitVec.toNat (addr_inj (asW v) (asW j) (asW i) wj wi e)
      simpa only [small i hi, small j hj] using samen
    cases w <;> simp [slot, Write.apply, put, cross, cross', neq, h]

/-- Fold physical memory transitions in actual increasing counter order. -/
def countMem (advance : Nat → Memory → Memory) (first : Nat) (m : Memory) : Nat → Memory
  | 0 => m
  | n+1 => advance (first+n) (countMem advance first m n)

theorem count_refines (advance : Nat → Memory → Memory) (effect : Nat → BiosPaging.Entry → Write)
    (b first count j : Nat) (m : Memory) (bound : first+count ≤ 2^29) (hj : j < 2^29)
    (hw : ∀ i mem, first ≤ i → i < first+count →
      advance i mem = (effect i (slot b mem i)).apply b i mem) :
    slot b (countMem advance first m count) j =
      BiosPaging.run (fun i e => (effect i e).entry e) first count (slot b m) j := by
  induction count with
  | zero => rfl
  | succ n ih =>
    have prev := ih (by omega) (fun i mem hlo hhi => hw i mem hlo (by omega))
    rw [countMem, hw _ _ (by omega) (by omega), slot_apply _ _ _ _ _ (by omega) hj]
    simp only [BiosPaging.run]
    split <;> rename_i h
    · subst j; rw [prev]
    · exact prev

/-- All five repeating blocks in the linked entrypoint. -/
inductive Loop where | root | fallback | huge | large | mark

def Loop.params (k : Loop) (l : Layout) : Nat × Nat × Nat × List Op := match k with
  | .root => (l.pml4,13,0,rootBody l) | .fallback => (l.pdpt,121,0,fallbackBody l)
  | .huge => (l.pdpt,72,0,hugeBody l) | .large => (l.pds,150,0,largeBody l)
  | .mark => (l.pds,193,1536,mmioBody l)

def Loop.count : Loop → Nat | .root => 64 | .fallback => 4 | .huge => 32768
                             | .large => 2048 | .mark => 512

def Loop.write (k : Loop) (l : Layout) (i : Nat) (e : BiosPaging.Entry) : Write := match k with
  | .root => .pair (ptr (asW l.pdpt) (asW i)) 0 | .fallback => .low (ptr (asW l.pds) (asW i))
  | .huge => .pair (BiosPaging.huge (asW i)).1 (BiosPaging.huge (asW i)).2
  | .large => .pair (BiosPaging.large (asW i)).1 (BiosPaging.large (asW i)).2 | .mark => .low (mmio e).1

/-- Execution at the modeled header, with arbitrary dead-register seed. -/
def Loop.advance (k : Loop) (l : Layout) (s : Cpu) (i : Nat) (m : Memory) : Memory :=
  let (_,pc,_,ops) := k.params l
  (exec ops {s with c := asW i, mem := m, pc := asW pc}).mem

theorem body_write (k : Loop) (l : Layout) (s : Cpu) (i : Nat) (m : Memory) :
    let b := (k.params l).1
    k.advance l s i m = (k.write l i (slot b m i)).apply b i m := by
  let t := {s with c := asW i, mem := m}
  cases k with
  | root => exact (root_step l t).2.2
  | fallback => exact (fallback_step l t).2.2
  | huge => exact (huge_step l t).2.2
  | large => exact (large_step l t).2.2
  | mark => exact (mmio_step l t).2.2

/-- Complete counted execution of each actual block, projected to physical
entries, equals the functional loop specification on arbitrary initial memory. -/
theorem counted_body_refines (k : Loop) (l : Layout) (s : Cpu) (m : Memory) (j : Nat)
    (hj : j < 2^29) :
    let (base,_,first,_) := k.params l
    slot base (countMem (k.advance l s) first m k.count) j =
      BiosPaging.run (fun i e => (k.write l i e).entry e) first k.count (slot base m) j := by
  apply count_refines
  · cases k <;> dsimp only [Loop.params, Loop.count] <;> decide
  · exact hj
  · intro i mem _ _; exact body_write k l s i mem

end BiosLoopCode
