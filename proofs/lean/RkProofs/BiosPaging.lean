import RkProofs.BiosBV
open BiosBV

/-! BIOS bootstrap paging contracts. Dword expressions model code32 arithmetic, not
host-width pointer arithmetic. The memory model is an array of 8-byte entries.
Physical symbol placement, zero-fill of .bss, CPU paging features and absence of
concurrent modification are loader/hardware assumptions. 32768 GiB is 32 TiB. -/
namespace BiosPaging

abbrev W := BitVec 32
abbrev Q := BitVec 64
abbrev Entry := W × W

/-- Run exactly `count` increasing stores starting at `first`; the counter of
remaining iterations strictly decreases. `f` can also model a read-modify-write. -/
def run (f : Nat → Entry → Entry) (first : Nat) : Nat → (Nat → Entry) → Nat → Entry
  | 0, m => m
  | n+1, m => let k := first+n; let prev := run f first n m
              fun j => if j = k then f k (prev k) else prev j

theorem run_result (f : Nat → Entry → Entry) (first count : Nat) (m : Nat → Entry) (j : Nat) :
    run f first count m j = if first ≤ j ∧ j < first+count then f j (m j) else m j := by
  induction count with
  | zero => simp [run]; omega
  | succ n ih =>
    simp only [run]
    by_cases h : j = first+n
    · subst j; rw [ite_eq_left rfl, ih]; simp
    · simp only [ite_eq_right h, ih]; split <;> split <;> simp_all <;> omega

/-- All five INC/CMP/JNE loops terminate before any 32-bit counter wrap and
both dword writes (or just the low write) stay inside the reserved table. -/
theorem loop_bounds (first limit slots i : Nat)
    (shape : (first,limit,slots) = (0,64,512) ∨ (first,limit,slots) = (0,32768,32768) ∨
      (first,limit,slots) = (0,4,32768) ∨ (first,limit,slots) = (0,2048,2048) ∨
      (first,limit,slots) = (1536,2048,2048)) (_lo : first ≤ i) (hi : i < limit) :
    8*i+7 < 8*slots ∧ i+1 < 2^32 ∧ limit-(i+1) < limit-i ∧
    (i+1 ≠ limit ↔ i+1 < limit) := by
  simp only [Prod.mk.injEq] at shape; omega

def ptr (base i : W) : W := (base + (i <<< 12)) ||| 3
def huge (i : W) : Entry := ((i <<< 30) ||| 0x83, i >>> 2)
def large (i : W) : Entry := ((i <<< 21) ||| 0x83, i >>> 11)
def mmio (e : Entry) : Entry := (e.1 ||| 0x18, e.2)
def word (e : Entry) : Q := e.2 ++ e.1

theorem pointer_exact (base i : W) (aligned : base &&& 4095 = 0)
    (fits : base.toNat + i.toNat * 4096 + 3 < 2^32) :
    (ptr base i).toNat = base.toNat + i.toNat * 4096 + 3 := by
  have h : ptr base i = base + i * 4096 + 3 := by unfold ptr; boot_bv
  rw [h]; simp [BitVec.toNat_add, BitVec.toNat_mul]; omega

/-- Reconstruct the encoded 64-bit entry from the two actual 32-bit stores. -/
theorem huge_exact (i : W) : word (huge i) = (i.zeroExtend 64 <<< 30) ||| 0x83 := by
  unfold word huge; boot_bv

theorem large_exact (i : W) : word (large i) = (i.zeroExtend 64 <<< 21) ||| 0x83 := by
  unfold word large; boot_bv

/-- Walk index from PML4/PDPT (and PD on fallback), decode leaf, add offset. -/
def hugeIndex (a : Q) : W := (((a >>> 39) &&& 511) * 512 + ((a >>> 30) &&& 511)).truncate 32
def largeIndex (a : Q) : W := (((a >>> 30) &&& 511) * 512 + ((a >>> 21) &&& 511)).truncate 32

private theorem hugeIndex_value (a : Q) (covered : a < 0x200000000000) :
    (hugeIndex a).toNat = a.toNat / 1073741824 := by
  unfold hugeIndex; boot_bv

private theorem huge_regular (i : W) : (word (huge i)).toNat = i.toNat * 1073741824 + 131 := by
  unfold word huge; boot_bv

private theorem huge_patched (i : W) : (word (mmio (huge i))).toNat = i.toNat * 1073741824 + 155 := by
  unfold word mmio huge; simp only [BitVec.or_assoc]; boot_bv

theorem huge_walk (a : Q) (covered : a < 0x200000000000) :
    let i := hugeIndex a
    let e := if i = 3 then mmio (huge i) else huge i
    i < 32768 ∧ (word e &&& ~~~0x3fffffff) + (a &&& 0x3fffffff) = a ∧
    (word e &&& 4095) = (if 0xc0000000 ≤ a ∧ a < 0x100000000 then 0x9b else 0x83) := by
  have idx := hugeIndex_value a covered
  dsimp only; split <;> split <;>
    (have reg := huge_regular (hugeIndex a); have pat := huge_patched (hugeIndex a); boot_bv)

private theorem largeIndex_value (a : Q) (covered : a < 0x100000000) :
    (largeIndex a).toNat = a.toNat / 2097152 := by
  unfold largeIndex; boot_bv

private theorem large_regular (i : W) : (word (large i)).toNat = i.toNat * 2097152 + 131 := by
  unfold word large; boot_bv

private theorem large_patched (i : W) : (word (mmio (large i))).toNat = i.toNat * 2097152 + 155 := by
  unfold word mmio large; simp only [BitVec.or_assoc]; boot_bv

theorem large_walk (a : Q) (covered : a < 0x100000000) :
    let i := largeIndex a
    let e := if 1536 ≤ i then mmio (large i) else large i
    i < 2048 ∧ (word e &&& ~~~0x1fffff) + (a &&& 0x1fffff) = a ∧
    (word e &&& 4095) = (if 0xc0000000 ≤ a then 0x9b else 0x83) := by
  have idx := largeIndex_value a covered
  dsimp only; split <;> split <;>
    (have reg := large_regular (largeIndex a); have pat := large_patched (largeIndex a); boot_bv)

abbrev Mem := Nat → Entry
def zeroBss : Mem := fun _ => (0,0)
def asW (i : Nat) : W := BitVec.ofNat 32 i

def root (pdpt : W) : Mem := run (fun i _ => (ptr pdpt (asW i), 0)) 0 64 zeroBss
def fallbackNext (pds : W) : Mem := run (fun i old => (ptr pds (asW i), old.2)) 0 4 zeroBss
def hugeTable : Mem := run (fun _ => mmio) 3 1 (run (fun i _ => huge (asW i)) 0 32768 zeroBss)
def largeTable : Mem := run (fun _ => mmio) 1536 512 (run (fun i _ => large (asW i)) 0 2048 zeroBss)

theorem root_post (pdpt : W) (j : Nat) : root pdpt j =
    if j < 64 then (ptr pdpt (asW j), 0) else (0,0) := by simp [root, run_result, zeroBss]
theorem fallback_next_post (pds : W) (j : Nat) : fallbackNext pds j =
    if j < 4 then (ptr pds (asW j), 0) else (0,0) := by simp [fallbackNext, run_result, zeroBss]
theorem huge_post (j : Nat) (h : j < 32768) : hugeTable j =
    if j = 3 then mmio (huge (asW j)) else huge (asW j) := by
  have iff : (3 ≤ j ∧ j < 4) ↔ j = 3 := by omega
  simp [hugeTable, run_result, h, iff]
theorem large_post (j : Nat) (h : j < 2048) : largeTable j =
    if 1536 ≤ j then mmio (large (asW j)) else large (asW j) := by
  simp [largeTable, run_result, h]

/-- After masking pointer flags, adding the 8-byte hardware sub-index reaches
exactly the flattened slot used by the corresponding assembly store. -/
theorem next_slot (base parent child : W) (aligned : base &&& 4095 = 0) :
    (ptr base parent &&& 0xfffff000) + child * 8 = base + (parent * 512 + child) * 8 := by
  unfold ptr; boot_bv

/-- Identity and cache flag result read from the final loop-produced memory. -/
theorem huge_table_walk (a : Q) (covered : a < 0x200000000000) :
    let e := hugeTable (hugeIndex a).toNat
    (word e &&& ~~~0x3fffffff) + (a &&& 0x3fffffff) = a ∧
    (word e &&& 4095) = (if 0xc0000000 ≤ a ∧ a < 0x100000000 then 0x9b else 0x83) := by
  obtain ⟨bound, walk⟩ := huge_walk a covered
  have h : (hugeIndex a).toNat < 32768 := bound
  dsimp only; rw [huge_post _ h]; simp only [asW, BitVec.ofNat_toNat];
  have eq : ((hugeIndex a).toNat = 3) ↔ hugeIndex a = 3 := by
    change (hugeIndex a).toNat = (3 : W).toNat ↔ _; exact ⟨BitVec.eq_of_toNat_eq, congrArg BitVec.toNat⟩
  simpa [eq] using walk

/-- Identity and cache flag result read from the final loop-produced memory. -/
theorem large_table_walk (a : Q) (covered : a < 0x100000000) :
    let e := largeTable (largeIndex a).toNat
    (word e &&& ~~~0x1fffff) + (a &&& 0x1fffff) = a ∧
    (word e &&& 4095) = (if 0xc0000000 ≤ a then 0x9b else 0x83) := by
  obtain ⟨bound, walk⟩ := large_walk a covered
  have h : (largeIndex a).toNat < 2048 := bound
  dsimp only; rw [large_post _ h]; simp only [asW, BitVec.ofNat_toNat];
  exact walk
-- Decoding the nonleaf pointer then applying the child index selects the
-- exact physical address of the loop store, not just an abstract flat index.
theorem nonleaf_child_address (base parent child : W)
    (aligned : base &&& 4095 = 0) (fits : base ≤ 0xfffc0000)
    (hp : parent < 64) (hc : child < 512) :
    ((ptr base parent &&& 0xfffff000).zeroExtend 64) + child.zeroExtend 64 * 8 =
    base.zeroExtend 64 + (parent.zeroExtend 64 * 512 + child.zeroExtend 64) * 8 := by
  unfold ptr; boot_bv

theorem walk_ancestor_bounds (a : Q) :
    (a < 0x200000000000 → ((a >>> 39) &&& 511) < 64) ∧
    (a < 0x100000000 → ((a >>> 39) &&& 511) = 0 ∧ ((a >>> 30) &&& 511) < 4) := by boot_bv
end BiosPaging
