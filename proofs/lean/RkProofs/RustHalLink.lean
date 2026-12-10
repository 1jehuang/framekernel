import RkProofs.RustHalCostGen
import RkProofs.RustSidedoorOps

/-!
# HAL refinement of the side-door prices (extracted `HalMapper` + `hal::cost`)

`halMayCharge c` over-approximates the hardware counters the production
`HalMapper` call for `c` can bump (generated from the Rust call graph). The
theorems below say the model price `charge c` never hides hardware work: a
price component that is 0 has no reachable counter of that kind. The converse
(the work really happens) is the runtime `sidedoor_hal::boot_selftest`.

Known exception: `map4k` may reach TLB counters, but only when it replaces a
present leaf (`map_4k_borrowed`: `!present || flush_tlb(vaddr)`); the side door
maps holes, which the boot self-test checks (`flushes == 0` for populate).
-/

namespace FormLang.RustHalLink
open FormLang FormLang.RustGen

def tlbKinds : List HalCost :=
  [.Ipi, .TlbLocalPage, .TlbLocalFull, .TlbRemotePage, .TlbRemoteFull, .Cr3Switch]

def none_of (ks l : List HalCost) : Bool := ks.all (fun k => !l.contains k)

/-- The deferred-flush premise: clearing or downgrading a leaf issues no TLB
operation, no IPI and no CR3 write (shootdown is only `flush`). -/
theorem stale_ops_no_tlb :
    none_of tlbKinds (halMayCharge .unmap4k) = true ∧
    none_of tlbKinds (halMayCharge .protect4k) = true := by decide

/-- A model call priced with no flush reaches no TLB/IPI/CR3 counter (all calls but `map4k`). -/
theorem flush_free_sound (c : MCall) (hc : c ≠ .map4k) (h0 : (charge c).get .flush = 0) :
    none_of tlbKinds (halMayCharge c) = true := by
  cases c <;> first | exact absurd rfl hc | (revert h0; decide) | rfl

/-- A model call priced with no allocation reaches no frame/page-table allocation counter
(every call, including the stale ops since their K-b3 unshare is priced). -/
theorem alloc_free_sound (c : MCall) (h0 : (charge c).get .alloc = 0) :
    none_of [.FrameAlloc, .PtPageAlloc] (halMayCharge c) = true := by
  cases c <;> first | (revert h0; decide) | rfl

/-- A model call priced with no zeroing reaches no page-zeroing counter (every call). -/
theorem zero_free_sound (c : MCall) (h0 : (charge c).get .zero = 0) :
    none_of [.PageZeroed] (halMayCharge c) = true := by
  cases c <;> first | (revert h0; decide) | rfl

/-- Since O(1) fork (K-b3, lazily shared user page tables), clearing or
downgrading a leaf may first unshare the page-table path (`private_path` →
`make_path_private` → `unshare_link` → `alloc_zero`), allocating and zeroing
a frame per shared level (at most 3). Found by this link; now priced:
`UNMAP_4K`/`PROTECT_4K` charge 3 allocations and 3 zeroings. -/
theorem stale_ops_unshare_excess :
    halMayCharge .unmap4k = [.PageZeroed, .FrameAlloc] ∧
    halMayCharge .protect4k = [.PageZeroed, .FrameAlloc] ∧
    (charge .unmap4k).get .alloc = 3 ∧ (charge .unmap4k).get .zero = 3 ∧
    (charge .protect4k).get .alloc = 3 ∧ (charge .protect4k).get .zero = 3 := by decide

/-- `switchRoot` (snapshot/restore) may do only CR3 work plus local TLB
invalidation: since the PCID switch path (`pcid::switch_cr3` / KPTI CR3
pair) can reach `tlb::exec` for a recycled PCID, the extracted may-set grew
from `[Cr3Switch]` to include local page/full flushes. Never a remote
shootdown, allocation, zeroing or copy. -/
theorem switchRoot_only_cr3 :
    halMayCharge .switchRoot = [.Cr3Switch, .TlbLocalPage, .TlbLocalFull] := by decide

/-! ### (e) Real mm syscalls vs the `linux_run` price list

`linuxMay op` = counters the extracted `linuxRunP op` skeleton may bump.
`sysMayCharge` is extracted from the real `sys_*` handlers in linux_abi.rs. -/

def progCalls : Prog MCall Unit → List MCall
  | .op c => [c]
  | .skip => []
  | .seq p q => progCalls p ++ progCalls q
  | .ite _ p q => progCalls p ++ progCalls q
  | .rep _ p => progCalls p

def linuxMay (op : LinuxOp) : List HalCost := (progCalls (linuxRunP op)).flatMap halMayCharge

def subL (a b : List HalCost) : Bool := a.all (b.contains ·)

/- These equalities pin the difference between two generated lists. The syscall
closure merges same-named functions, including references in ghost code. A
listed counter need not be incurred at runtime; its absence from the price
model is not evidence that a real handler incurs no such cost. -/
/-- Gap: real `munmap` may also reach a CR3 switch (file write-back path),
which `linux_run`'s `Munmap` does not price. (Its K-b3 path-unsharing
allocation is inside `halMayCharge .unmap4k`, see `stale_ops_unshare_excess`.)
Before K-b3 this was `subL ... = true` (no excess). -/
theorem munmap_excess (n : Nat) :
    (sysMayCharge .munmap).filter (fun k => !(linuxMay (.Munmap n)).contains k) =
      [.Cr3Switch, .PtPageAlloc, .HeapAlloc] := by
  simp only [linuxMay, linuxRunP, progCalls]; decide

/-- Gap (documented, regression-pinned): real `mprotect` may also allocate and
zero (CoW break via `alloc_frame_reclaim`), which the `Mprotect` price omits. -/
theorem mprotect_excess (n : Nat) :
    (sysMayCharge .mprotect).filter (fun k => !(linuxMay (.Mprotect n)).contains k) =
      [.Cr3Switch, .PtPageAlloc, .HeapAlloc] := by
  simp only [linuxMay, linuxRunP, progCalls]; decide

/-- Gap: real `mmap` may also flush TLBs (MAP_FIXED replace via `unmap_owned_4k`)
and reach a CR3 switch (file write-back path), beyond the `MmapPopulate` price. -/
theorem mmap_excess (n : Nat) :
    (sysMayCharge .mmap).filter (fun k => !(linuxMay (.MmapPopulate n)).contains k) =
      [.Cr3Switch, .HeapAlloc] := by
  simp only [linuxMay, linuxRunP, progCalls]; decide

/-- Direct named calls only; transitive costs remain in `sysMayCharge`. -/
theorem munmap_no_direct_table_sites : munmapDirectTableSites = 0 := by decide

end FormLang.RustHalLink
