import RkProofs.RustLink
import RkProofs.RustHalCostGen
import FormLang.Calibrate

/-!
# Per-syscall worst-case cost bounds, billing soundness, c8a/c8i profiles

Three results, all over the extracted Rust definitions:

1. **Per-syscall worst-case bounds.** `linux_run_exact` says the extracted
   `linux_run` charges exactly `linux_price`. Here `linux_price` is shown
   monotone in its size argument, and the size of any argument that passes the
   extracted `hal::uaccess::is_valid_user_range` gate is bounded by the user
   address span. So every admitted `mmap(MAP_POPULATE)`, `munmap`, `mprotect`
   and `read`/`write` has a closed-form worst-case cost vector, independent of
   userspace input.

2. **Billing soundness.** A Lean mirror of `cpu_acct::charge_step`,
   `cpu_acct::stat_step` and the per-CPU dispatch/release/sample event model
   (`crates/kernel/verus/cpu_acct.rs`), re-proved here: for any history with a
   nondecreasing clock, billed + idle == elapsed (busy time billed exactly
   once, idle never), billed never exceeds wall time, a backward clock (thaw,
   TSC skew) bills nothing, and `cpu.stat` reads are monotone and cover the
   raw usage.

3. **c8a / c8i profiles.** `Calib` weightings for AWS `c8a.metal-24xl`
   (AMD EPYC 5th gen) and `c8i.metal` (Intel Xeon 6). The weights are the
   only calibrated input (worst-case ps per counted unit, to be refreshed from
   the bare-metal benchmark harness); every theorem below holds for any
   weights, and the concrete numbers are evaluated by `decide`.
-/

namespace FormLang.RustBilling
open FormLang FormLang.RustGen FormLang.RustLink

/-! ## 1. Per-syscall worst-case cost bounds -/

/-- `Cost.le` lifts through `scale`. -/
theorem scale_mono (c : Cost Res) {m n : Nat} (h : m ≤ n) : scale c m ≤ scale c n :=
  fun _ => Nat.mul_le_mul_left _ h

/-- The size argument of a Linux op. -/
def opSize : LinuxOp → Nat
  | .MmapPopulate n | .Munmap n | .Mprotect n | .Rw n => n

/-- The same op at another size. -/
def opWith : LinuxOp → Nat → LinuxOp
  | .MmapPopulate _, n => .MmapPopulate n
  | .Munmap _, n => .Munmap n
  | .Mprotect _, n => .Mprotect n
  | .Rw _, n => .Rw n

/-- `linux_price` is monotone in the op size: a bigger call never costs less. -/
theorem linuxPrice_mono (op : LinuxOp) {n : Nat} (h : opSize op ≤ n) :
    linuxPrice op ≤ linuxPrice (opWith op n) := by
  cases op with
  | MmapPopulate m => exact scale_mono _ h
  | Munmap m => exact Cost.add_le_add (scale_mono _ h) (Cost.le_refl _)
  | Mprotect m => exact Cost.add_le_add (scale_mono _ h) (Cost.le_refl _)
  | Rw m => exact scale_mono _ h

/-- Largest byte length the extracted user-range gate admits. -/
def MAX_USER_LEN : Nat := USER_MAX - USER_MIN

/-- Largest number of 4 KiB pages an admitted range spans. -/
def MAX_USER_PAGES : Nat := (MAX_USER_LEN + 4095) / 4096

/-- Pages covered by a byte length (`len.div_ceil(4096)`). -/
def pagesOf (len : Nat) : Nat := (len + 4095) / 4096

/-- The extracted `is_valid_user_range` bounds the length by the user span. -/
theorem valid_len_le {p len : Nat} (h : isValidUserRange p len = true) :
    len ≤ MAX_USER_LEN := by
  unfold isValidUserRange at h
  unfold MAX_USER_LEN
  split at h
  · omega
  · split at h
    · exact absurd h (by simp)
    · split at h
      · have := of_decide_eq_true h
        rename_i h1 h2 h3; simp at h2; omega
      · exact absurd h (by simp)

theorem valid_pages_le {p len : Nat} (h : isValidUserRange p len = true) :
    pagesOf len ≤ MAX_USER_PAGES :=
  Nat.div_le_div_right (Nat.add_le_add_right (valid_len_le h) _)

/-- Worst-case cost vector of each syscall kind (its price at the largest
admitted size). -/
def worst : LinuxOp → Cost Res
  | op => linuxPrice (opWith op (match op with
      | .Rw _ => MAX_USER_LEN
      | _ => MAX_USER_PAGES))

/-- A syscall whose size comes from a range that passed the user-range gate. -/
def Admitted (op : LinuxOp) : Prop :=
  ∃ p len, isValidUserRange p len = true ∧
    opSize op = (match op with | .Rw _ => len | _ => pagesOf len)

/-- **Per-syscall worst-case bound.** Every admitted syscall's metered cost
(exactly what the extracted `linux_run` charges) is bounded by `worst`. -/
theorem syscall_cost_le_worst (op : LinuxOp) (h : Admitted op) :
    cost HalM (linuxRun op) () ≤ worst op := by
  obtain ⟨p, len, hv, hs⟩ := h
  rw [linux_run_exact]
  apply linuxPrice_mono
  cases op <;> simp only [opSize] at hs ⊢ <;> rw [hs]
  · exact valid_pages_le hv
  · exact valid_pages_le hv
  · exact valid_pages_le hv
  · exact valid_len_le hv

/-! ### Calibrated time is linear in the size -/

theorem timeL_scale (u : Res → Nat) (c : Cost Res) (n : Nat) :
    ∀ l, timeL u (scale c n) l = n * timeL u c l
  | [] => by simp [timeL]
  | r :: rs => by
    simp only [timeL]; rw [timeL_scale u c n rs, Nat.mul_add]; congr 1
    show u r * (c.get r * n) = n * (u r * c.get r)
    simp only [Nat.mul_comm, Nat.mul_left_comm]

/-- Closed-form time of every syscall on any machine profile: per-unit time
times size, plus one flush for unmap/protect. -/
theorem syscall_time (κ : Calib Res) (op : LinuxOp) :
    κ.time (cost HalM (linuxRun op) ()) =
      match op with
      | .MmapPopulate n => n * κ.time (FRESH_FRAME + MAP_4K)
      | .Munmap n => n * κ.time UNMAP_4K + κ.time FLUSH
      | .Mprotect n => n * κ.time PROTECT_4K + κ.time FLUSH
      | .Rw n => n * κ.time COPY_BYTE := by
  rw [linux_run_exact]
  cases op <;> simp only [linuxPrice, Calib.time_add] <;> simp only [Calib.time, timeL_scale, timeL_add]

/-- Worst-case time of an admitted syscall on any profile. -/
theorem syscall_time_le_worst (κ : Calib Res) (op : LinuxOp) (h : Admitted op) :
    κ.time (cost HalM (linuxRun op) ()) ≤ κ.time (worst op) :=
  Calib.time_mono κ (syscall_cost_le_worst op h)

/-! ## 2. Billing soundness (`cpu_acct.rs` mirror) -/

def U64_MAX : Nat := 2 ^ 64 - 1

/-- `cpu_acct::charge_step` as written in Rust (`u64`, no wrap). -/
def chargeStep (acc since now : Nat) : Nat :=
  let d := if now > since then now - since else 0
  if acc > U64_MAX - d then U64_MAX else acc + d

/-- A charge is `min(acc + (now - since), u64::MAX)`; never decreases. -/
theorem chargeStep_spec (acc since now : Nat) (ha : acc ≤ U64_MAX) (hn : now ≤ U64_MAX) :
    chargeStep acc since now = min (acc + (now - since)) U64_MAX ∧
      acc ≤ chargeStep acc since now := by
  unfold chargeStep; simp only [Nat.min_def]; constructor <;> (repeat' split) <;> omega

/-- Freeze/thaw or TSC skew (clock behind the dispatch stamp) bills nothing. -/
theorem chargeStep_backward (acc since now : Nat) (ha : acc ≤ U64_MAX) (h : now ≤ since) :
    chargeStep acc since now = acc := by
  unfold chargeStep; simp only []; (repeat' split) <;> omega

/-- Samples within one uninterrupted `runq::Running` dispatch. -/
def billedSamples (acc cursor : Nat) : List Nat → Nat
  | [] => acc
  | t :: ts => billedSamples (chargeStep acc cursor t) (max cursor t) ts

/-- Even repeated or backward reads cannot double bill: only the greatest
observed timestamp matters, including when the accumulator saturates. -/
theorem billedSamples_exact (ts : List Nat) (acc cursor : Nat)
    (ha : acc ≤ U64_MAX) (ht : ∀ t ∈ ts, t ≤ U64_MAX) :
    billedSamples acc cursor ts = min (acc + (ts.foldl max cursor - cursor)) U64_MAX := by
  induction ts generalizing acc cursor with
  | nil => simp [billedSamples, Nat.min_eq_left ha]
  | cons t ts ih =>
    have h := (chargeStep_spec acc cursor t ha (ht t (by simp))).1
    have bound : chargeStep acc cursor t ≤ U64_MAX := h ▸ Nat.min_le_right ..
    have grows (xs : List Nat) (c : Nat) : c ≤ xs.foldl max c := by
      induction xs generalizing c with
      | nil => exact Nat.le_refl _
      | cons x xs ih' => exact Nat.le_trans (Nat.le_max_left ..) (ih' (max c x))
    have := grows ts (max cursor t)
    simp only [billedSamples, List.foldl_cons]
    rw [ih _ _ bound (fun x hx => ht x (List.mem_cons_of_mem _ hx)), h]
    omega

/-- One CPU's scheduler event (`Ev` in the Verus model). -/
inductive Ev | dispatch (t : Nat) | release (t : Nat) | sample (t : Nat)

def Ev.time : Ev → Nat
  | .dispatch t | .release t | .sample t => t

/-- Per-CPU state: billed total, running-since stamp, last event, ghost idle. -/
structure CpuSt where
  acc : Nat
  cur : Option Nat
  last : Nat
  idle : Nat

/-- One event: the running task is charged first (`put_current`/`charge`),
then the CPU is (re)assigned. -/
def step (s : CpuSt) (e : Ev) : CpuSt :=
  let t := e.time
  { acc := match s.cur with | some st => s.acc + (t - st) | none => s.acc
    idle := match s.cur with | some _ => s.idle | none => s.idle + (t - s.last)
    cur := match e with
      | .dispatch _ => some t
      | .release _ => none
      | .sample _ => s.cur.map (fun _ => t)
    last := t }

def run (s : CpuSt) (evs : List Ev) : CpuSt := evs.foldl step s

/-- The clock never runs backward across the history. -/
def Mono : Nat → List Ev → Prop
  | _, [] => True
  | l, e :: es => l ≤ e.time ∧ Mono e.time es

/-- Running stamp is the last event time (holds initially and is preserved). -/
def Wf (s : CpuSt) : Prop := ∀ st, s.cur = some st → st = s.last

theorem step_wf (s : CpuSt) (e : Ev) : Wf (step s e) := by
  intro st h
  cases e <;> simp only [step, Ev.time] at h ⊢
  · exact (Option.some.inj h).symm
  · cases h
  · cases hc : s.cur <;> rw [hc] at h <;> simp at h; exact h.symm

/-- **Conservation.** With a nondecreasing clock, every nanosecond between
the first and last event is billed exactly once or counted idle: busy time
is billed exactly once and idle time is never billed. -/
theorem conservation : ∀ (evs : List Ev) (s : CpuSt), Wf s → Mono s.last evs →
    (run s evs).acc + (run s evs).idle + s.last = (run s evs).last + s.acc + s.idle ∧
      s.last ≤ (run s evs).last
  | [], s, _, _ => by simp [run]; omega
  | e :: es, s, hw, ⟨hle, hm⟩ => by
    have ih := conservation es (step s e) (step_wf s e) hm
    simp only [run, List.foldl] at ih ⊢
    have hl : (step s e).last = e.time := rfl
    rw [hl] at ih
    have hstep : (step s e).acc + (step s e).idle + s.last = e.time + s.acc + s.idle := by
      cases hc : s.cur with
      | some st =>
        have := hw st hc
        simp only [step, hc]; omega
      | none => simp only [step, hc]; omega
    omega

/-- Initial idle CPU at boot/thaw time `t0`. -/
def init (t0 : Nat) : CpuSt := ⟨0, none, t0, 0⟩

/-- **Never overbilled.** Total billed CPU time on one CPU is at most the
wall-clock time elapsed, for any monotone history. -/
theorem billed_le_elapsed (t0 : Nat) (evs : List Ev) (h : Mono t0 evs) :
    (run (init t0) evs).acc ≤ (run (init t0) evs).last - t0 := by
  have := conservation evs (init t0) (by intro _ h; cases h) h
  simp only [init] at this ⊢; omega

/-- Billed CPU time never decreases along a history (prefix monotonicity). -/
theorem step_acc_mono (s : CpuSt) (e : Ev) : s.acc ≤ (step s e).acc := by
  cases hc : s.cur <;> simp only [step, hc] <;> omega

theorem run_acc_mono : ∀ (evs : List Ev) (s : CpuSt), s.acc ≤ (run s evs).acc
  | [], _ => Nat.le_refl _
  | e :: es, s => Nat.le_trans (step_acc_mono s e) (run_acc_mono es (step s e))

/-- An idle CPU (no dispatch) bills nothing, however long it idles. -/
theorem idle_bills_nothing : ∀ (evs : List Ev) (s : CpuSt), s.cur = none →
    (∀ e ∈ evs, ∀ t, e ≠ .dispatch t) → (run s evs).acc = s.acc
  | [], _, _, _ => rfl
  | e :: es, s, hc, hd => by
    have hc' : (step s e).cur = none := by
      cases e with
      | dispatch t => exact absurd rfl (hd _ (List.mem_cons_self ..) t)
      | release _ => rfl
      | sample _ => simp [step, hc]
    have := idle_bills_nothing es (step s e) hc' (fun x hx => hd x (List.mem_cons_of_mem _ hx))
    simp only [run, List.foldl] at this ⊢
    rw [this]; simp [step, hc]

/-- `cpu_acct::stat_step` as written in Rust. -/
def statStep (pu ps usage sys : Nat) : Nat × Nat :=
  if pu > U64_MAX - ps then (pu, ps) else
  let floor := pu + ps
  let total := if usage > floor then usage else floor
  let hi := total - pu
  let s := if sys < ps then ps else if sys > hi then hi else sys
  (total - s, s)

/-- **`cpu.stat` soundness.** user and system never go backward; reported
usage covers both the raw sample and the previous report. -/
theorem statStep_sound (pu ps usage sys : Nat) (hp : pu + ps ≤ U64_MAX) :
    let r := statStep pu ps usage sys
    pu ≤ r.1 ∧ ps ≤ r.2 ∧ usage ≤ r.1 + r.2 ∧ pu + ps ≤ r.1 + r.2 := by
  simp only [statStep]
  (repeat' split) <;> omega

/-- A raw sample already consistent with the previous read is reported exactly. -/
theorem statStep_exact (pu ps usage sys : Nat) (hp : pu + ps ≤ U64_MAX)
    (h1 : pu + ps ≤ usage) (h2 : ps ≤ sys) (h3 : sys ≤ usage - pu) :
    statStep pu ps usage sys = (usage - sys, sys) := by
  simp only [statStep]
  (repeat' split) <;> simp only [Prod.mk.injEq, and_true] <;> omega

/-! ## 3. AWS bare-metal profiles -/

def allRes : List Res := [.ptRead, .ptWrite, .alloc, .flush, .copy, .zero]

/-- `c8a.metal-24xl` (AMD EPYC 5th gen): worst-case picoseconds per counted
unit. PT access = DRAM miss; flush = cross-CCD shootdown with IPI ack;
copy/zero = single-core streaming bandwidth floor. Calibration input. -/
def c8a : Calib Res :=
  ⟨allRes, fun
    | .ptRead => 130_000 | .ptWrite => 130_000 | .alloc => 250_000
    | .flush => 6_000_000 | .copy => 100 | .zero => 450_000⟩

/-- `c8i.metal` (Intel Xeon 6): same counters, Intel worst-case weights. -/
def c8i : Calib Res :=
  ⟨allRes, fun
    | .ptRead => 120_000 | .ptWrite => 120_000 | .alloc => 250_000
    | .flush => 4_500_000 | .copy => 100 | .zero => 400_000⟩

/-- Per-page `mmap(MAP_POPULATE)` worst case: c8a 3.84 µs, c8i 3.56 µs. -/
example : c8a.time (FRESH_FRAME + MAP_4K) = 3_840_000 := by decide
example : c8i.time (FRESH_FRAME + MAP_4K) = 3_560_000 := by decide

/-- Single-page `munmap` worst case (one PTE clear, up to 3 K-b3 page-table
unshares, one remote shootdown): under 9 µs on c8a and under 7.2 µs on c8i. -/
theorem munmap1_c8a : c8a.time (cost HalM (linuxRun (.Munmap 1)) ()) ≤ 9_000_000 := by
  rw [syscall_time]; decide
theorem munmap1_c8i : c8i.time (cost HalM (linuxRun (.Munmap 1)) ()) ≤ 7_200_000 := by
  rw [syscall_time]; decide

/-- Absolute worst case of any admitted syscall of each kind on each profile
is a concrete finite number (whole 128 TiB user span), so no userspace input
can make a single syscall unbounded. -/
theorem worst_finite_c8a (op : LinuxOp) (h : Admitted op) :
    c8a.time (cost HalM (linuxRun op) ()) ≤ c8a.time (worst op) :=
  syscall_time_le_worst c8a op h

/-- c8i is never slower than c8a under these profiles, for every syscall. -/
theorem c8i_le_c8a (c : Cost Res) : c8i.time c ≤ c8a.time c := by
  simp only [Calib.time, timeL, c8i, c8a, allRes]
  omega

end FormLang.RustBilling
