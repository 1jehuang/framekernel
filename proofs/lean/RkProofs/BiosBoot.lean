import RkProofs.BiosPaging
import RkProofs.BiosHandoff

/-! Compose BIOS paging and register handoff for one link-resolved image.
`Layout.Valid` contains only arithmetic facts about ELF symbols. All intervals
are half-open in mathematical naturals: a wrapped endpoint cannot certify a
span. These proofs end at the first instruction of `bios_main`; in particular,
translation of the MBI *address* does not validate its length or contents. -/
namespace BiosBoot

structure Layout where
  imageLo : Nat
  imageHi : Nat
  entry32 : Nat
  longEntry : Nat
  gdt : Nat
  gdtPtr : Nat
  root : Nat
  pdpt : Nat
  pds : Nat
  stackLo : Nat
  stackTop : Nat
  biosMain : Nat
  afterCall : Nat
  deriving Repr

/-- Layout checked by the linked-image certificate. The code and descriptors
precede writable boot scratch; the three tables and stack are disjoint. -/
def Layout.Valid (l : Layout) : Prop :=
  l.imageLo ≤ l.entry32 ∧ l.entry32 < l.longEntry ∧ l.longEntry < l.afterCall ∧
  l.afterCall < l.gdt ∧ l.gdt + 24 = l.gdtPtr ∧ l.gdtPtr + 6 ≤ l.biosMain ∧
  l.biosMain < l.root ∧ l.root % 4096 = 0 ∧ l.root + 4096 = l.pdpt ∧
  l.pdpt + 64 * 4096 = l.pds ∧ l.pds + 4 * 4096 = l.stackLo ∧
  l.stackLo + 256 * 1024 = l.stackTop ∧ l.stackTop ≤ l.imageHi ∧ l.imageHi ≤ 2^32

instance (l : Layout) : Decidable l.Valid := by unfold Layout.Valid; infer_instance

/-- Addresses supplied by the binary; initial register contents remain free. -/
def Layout.bind (l : Layout) (i : BiosHandoff.Input) : BiosHandoff.Input :=
  { i with root := BitVec.ofNat 32 l.root, stack := BitVec.ofNat 64 l.stackTop,
           biosMain := BitVec.ofNat 64 l.biosMain, retAddr := BitVec.ofNat 64 l.afterCall }

/-- Includes all instruction bytes before the paging switch and after it,
all six GDTR bytes and all 24 GDT bytes, and both stack-save and CALL slots.
The whole image is intentionally covered rather than a list of single PCs. -/
def InImage (l : Layout) (a : Nat) := l.imageLo ≤ a ∧ a < l.imageHi

theorem stack_slot_in_image (l : Layout) (v : l.Valid) {k : Nat} (hk : k < 8) :
    InImage l (l.stackTop - 8 + k) := by
  simp only [Layout.Valid] at v
  unfold InImage; omega

/-- The pre-call AND is exact alignment, and the CALL push cannot underflow. -/
theorem return_slot (l : Layout) (v : l.Valid) :
    ((BitVec.ofNat 64 l.stackTop &&& 0xfffffffffffffff0) - 8 : BitVec 64) =
      BitVec.ofNat 64 (l.stackTop - 8) := by
  simp only [Layout.Valid] at v
  have h : l.stackTop % 16 = 0 := by omega
  have hlow : (BitVec.ofNat 64 l.stackTop &&& 15 : BitVec 64) = 0 := by
    apply BitVec.eq_of_toNat_eq
    change ((l.stackTop % 2^64) &&& (2^4 - 1)) = 0
    rw [Nat.and_two_pow_sub_one_eq_mod]
    omega
  have heq (x : BitVec 64) (hz : x &&& 15 = 0) : x &&& 0xfffffffffffffff0 = x := by
    calc
      _ = (x &&& 15) ||| (x &&& 0xfffffffffffffff0) := by rw [hz]; exact BitVec.zero_or.symm
      _ = x &&& (15 ||| 0xfffffffffffffff0) := BitVec.and_or_distrib_left.symm
      _ = x := BitVec.and_allOnes
  rw [heq _ hlow]
  have ge : 8 ≤ l.stackTop := by omega
  apply BitVec.eq_of_toNat_eq
  simp [BitVec.toNat_sub]; omega

open BiosPaging

/-- Physical address and permissions extracted from the loop-written leaf. -/
def leafResult (oneGiB : Bool) (a : Q) : Q × Q :=
  if oneGiB then
    let e := word (hugeTable (hugeIndex a).toNat)
    ((e &&& ~~~0x3fffffff) + (a &&& 0x3fffffff), e &&& 4095)
  else
    let e := word (largeTable (largeIndex a).toNat)
    ((e &&& ~~~0x1fffff) + (a &&& 0x1fffff), e &&& 4095)

/-- For low 4 GiB PML4 index is zero. Test the *stored* nonleaf words
(including present/write bits) against physical bases from the linked image,
not merely the branch's leaf array. The fallback PDPT index is 0..3. -/
def walkLow (l : Layout) (oneGiB : Bool) (a : Q) : Option (Q × Q) :=
  let j := ((a >>> 39) &&& 511).toNat
  let k := ((a >>> 30) &&& 511).toNat
  if a < 0x100000000 ∧ word (root (asW l.pdpt) j) = BitVec.ofNat 64 (l.pdpt + 3) ∧
      (oneGiB = true ∨ word (fallbackNext (asW l.pds) k) = BitVec.ofNat 64 (l.pds + k*4096 + 3))
  then some (leafResult oneGiB a) else none

def lowFlags (a : Q) : Q := if 0xc0000000 ≤ a then 0x9b else 0x83

private theorem w_aligned (n : Nat) (hn : n % 4096 = 0) : asW n &&& 4095 = 0 := by
  apply BitVec.eq_of_toNat_eq
  change ((n % 2^32) &&& (2^12 - 1)) = 0
  rw [Nat.and_two_pow_sub_one_eq_mod]; omega

private theorem pointer_word (base k : Nat) (ha : base % 4096 = 0)
    (hf : base + k*4096 + 3 < 2^32) :
    word (ptr (asW base) (asW k), 0) = BitVec.ofNat 64 (base + k*4096 + 3) := by
  have hb : (asW base).toNat = base := by simp [asW]; omega
  have hk : (asW k).toNat = k := by simp [asW]; omega
  have hp := pointer_exact (asW base) (asW k) (w_aligned _ ha) (by simpa [hb,hk] using hf)
  apply BitVec.eq_of_toNat_eq
  simp [word, BitVec.toNat_append, hp, hb, hk]; omega

theorem low_walk (l : Layout) (v : l.Valid) (b : Bool) (a : Q) (lo : a < 0x100000000) :
    walkLow l b a = some (a, lowFlags a) := by
  simp only [Layout.Valid] at v
  obtain ⟨hz, hk⟩ := (walk_ancestor_bounds a).2 lo
  let k := ((a >>> 30) &&& 511).toNat
  have hk' : k < 4 := hk
  have r : word (root (asW l.pdpt) 0) = BitVec.ofNat 64 (l.pdpt + 3) := by
    rw [root_post]; simp only [Nat.zero_lt_succ, ↓reduceIte]
    exact pointer_word l.pdpt 0 (by omega) (by omega)
  have f : word (fallbackNext (asW l.pds) k) = BitVec.ofNat 64 (l.pds + k*4096 + 3) := by
    rw [fallback_next_post, ite_eq_left hk']; exact pointer_word _ _ (by omega) (by omega)
  have upper : a < 0x200000000000 := by
    change a.toNat < 2^45
    change a.toNat < 2^32 at lo
    omega
  unfold walkLow
  rw [ite_eq_left (And.intro lo (And.intro (by rw [hz]; exact r) (Or.inr f)))]
  cases b with
  | true =>
    have ⟨x,y⟩ := huge_table_walk a upper
    simp only [leafResult, ↓reduceIte, x, y, lo, and_true, lowFlags]
  | false =>
    have ⟨x,y⟩ := large_table_walk a lo
    simp only [leafResult, Bool.false_eq_true, ↓reduceIte, x, y, lowFlags]

/-- Residual conditions outside the mathematical table walk: GRUB actually
loads the linked bytes at their certified physical addresses and zeros BSS;
A20, physical address width, selected page-size support, and hardware memory
accesses behave as specified. An identity mapping is not evidence of RAM. -/
structure Environment where
  legacyEntry : Bool
  setupMemory : Bool
  legalControls : Bool
  physicalAccess : Bool
  descriptors : Bool
  callMemory : Bool

def Environment.Ready (e : Environment) : Prop :=
  e.legacyEntry ∧ e.setupMemory ∧ e.legalControls ∧ e.physicalAccess ∧
  e.descriptors ∧ e.callMemory

def LowIdentity (l : Layout) (b : Bool) : Prop :=
  ∀ a : Q, a < 0x100000000 → walkLow l b a = some (a, lowFlags a)

/-- Specification bridge, not an executable CR3 implementation. In particular
`translations` is *not* an independent success input to `composed_handoff`. -/
noncomputable def platform (l : Layout) (b : Bool) (e : Environment) : BiosHandoff.Platform := by
  classical
  exact ⟨e.legacyEntry, e.setupMemory, e.legalControls, e.physicalAccess && decide (LowIdentity l b),
    e.descriptors, e.callMemory⟩

/-- Both modeled CPUID branches deliver the same ABI at the first Rust
instruction and identity-translate every image byte (code, tables, descriptor
operands, data, stack), plus the supplied MBI start. Further Rust accesses,
firmware hardware behavior, relocations, and ELF loading are not proved. -/
theorem composed_handoff (l : Layout) (v : l.Valid) (b : Bool) (e : Environment)
    (h : e.Ready) (i : BiosHandoff.Input) :
    (∃ out, BiosHandoff.run (platform l b e) (l.bind i) = some out ∧
      out.mode = .long64 ∧ out.rip = BitVec.ofNat 64 l.biosMain ∧
      out.cr3 = asW l.root ∧ out.rdi = i.magic.setWidth 64 ∧ out.rsi = i.mbi.setWidth 64 ∧
      out.returnSlot = (BitVec.ofNat 64 (l.stackTop - 8), BitVec.ofNat 64 l.afterCall) ∧
      out.rsp = BitVec.ofNat 64 (l.stackTop - 8) ∧ out.rsp &&& 15 = 8) ∧
    (∀ n, InImage l n → walkLow l b (BitVec.ofNat 64 n) =
      some (BitVec.ofNat 64 n, lowFlags (BitVec.ofNat 64 n))) ∧
    walkLow l b (i.mbi.setWidth 64) = some (i.mbi.setWidth 64, lowFlags (i.mbi.setWidth 64)) := by
  classical
  obtain ⟨h₁,h₂,h₃,phys,h₅,h₆⟩ := h
  have allLow : LowIdentity l b := low_walk l v b
  have trans : (platform l b e).translations := by simp [platform, phys, allLow]
  have hw := BiosHandoff.handoff (platform l b e) (l.bind i) h₁ h₂ h₃ trans h₅ h₆
  refine ⟨⟨_, hw, rfl, rfl, rfl, rfl, rfl, ?_, return_slot l v, BiosHandoff.align_call _⟩, ?_, ?_⟩
  · exact congrArg (fun sp => (sp, BitVec.ofNat 64 l.afterCall)) (return_slot l v)
  · intro n hn
    apply allLow
    change n % 2^64 < 2^32
    unfold Layout.Valid at v; unfold InImage at hn; omega
  · apply allLow
    change (i.mbi.setWidth 64).toNat < 2^32
    simp only [BitVec.toNat_setWidth]
    have := i.mbi.isLt
    omega

end BiosBoot
