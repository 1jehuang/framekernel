import Std

/-!
# `syscall_entry`: linked-byte contracts for entry prologue and sysret exit

`SyscallPush` certifies only the 15 pushes. This module decodes and executes
the *whole* linked stub (checked by `scripts/verify-syscall-stub-lean.py`):

* `entryContract`: from `swapgs` up to the `call` into Rust. GS pair swapped,
  user RSP parked in the slot (`gs:[8]`), CR3 := `kcr3` (`gs:[48]`) unless 0,
  RSP from `gs:[0]`, the 15-word `SyscallFrame` written at `kernel_rsp - 120`,
  RBP = RDI = frame pointer, RSP 16-byte aligned, DF = 0, and no other
  register or memory write.
* `exitContract`: from the instruction after the `call` to `sysretq`. Every
  GPR except RAX (the dispatch result) and RSP is reloaded from its named frame
  slot, RSP := `gs:[8]`, CR3 := `ucr3` (`gs:[56]`) unless 0, GS pair swapped
  back, no memory write, and the path ends in the 64-bit `sysretq`.

Model (trusted): x86-64 semantics of the decoded instruction forms below; memory
is the callee-havocked initial function `mem` plus a write log (newest first),
so reads through the log require address (dis)equalities that `bv_decide`
discharges; no faults, interrupts (IF = 0 by FMASK) or concurrent writers; the
Rust callee preserves RBP and GS.base (SysV / no swapgs in Rust).
Anything not decoded makes the run fail (`none`), so the theorems reject it.
-/

namespace SyscallStub

set_option linter.unusedSimpArgs false

/-- GPRs in x86 encoding order: rax rcx rdx rbx rsp rbp rsi rdi r8..r15. -/
structure Regs where
  (r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 r13 r14 r15 : BitVec 64)
  deriving DecidableEq

def Regs.get (g : Regs) : Nat → BitVec 64
  | 0 => g.r0 | 1 => g.r1 | 2 => g.r2 | 3 => g.r3 | 4 => g.r4 | 5 => g.r5
  | 6 => g.r6 | 7 => g.r7 | 8 => g.r8 | 9 => g.r9 | 10 => g.r10 | 11 => g.r11
  | 12 => g.r12 | 13 => g.r13 | 14 => g.r14 | _ => g.r15

def Regs.set (g : Regs) (n : Nat) (v : BitVec 64) : Regs :=
  match n with
  | 0 => { g with r0 := v } | 1 => { g with r1 := v } | 2 => { g with r2 := v }
  | 3 => { g with r3 := v } | 4 => { g with r4 := v } | 5 => { g with r5 := v }
  | 6 => { g with r6 := v } | 7 => { g with r7 := v } | 8 => { g with r8 := v }
  | 9 => { g with r9 := v } | 10 => { g with r10 := v } | 11 => { g with r11 := v }
  | 12 => { g with r12 := v } | 13 => { g with r13 := v } | 14 => { g with r14 := v }
  | _ => { g with r15 := v }

def Regs.ofFn (f : Nat → BitVec 64) : Regs :=
  ⟨f 0, f 1, f 2, f 3, f 4, f 5, f 6, f 7, f 8, f 9, f 10, f 11, f 12, f 13, f 14, f 15⟩

structure St where
  regs : Regs
  gs : BitVec 64      -- active GS.base
  kgs : BitVec 64     -- IA32_KERNEL_GS_BASE
  cr3 : BitVec 64
  zf : Bool
  df : Bool
  ifl : Bool          -- RFLAGS.IF
  ac : Bool           -- RFLAGS.AC (SMAP override)
  glob : Nat → Bool   -- `cmp byte ptr [rip + d], 0` is zero (unknown kernel flags)
  fx : BitVec 64      -- abstract x87/SSE register state
  fxlog : List (BitVec 64 × BitVec 64)  -- FXSAVE areas written (address, state), newest first
  fxc : Nat → BitVec 64  -- FX image at `[rip + d]` (constant kernel reset image)
  mem : BitVec 64 → BitVec 64
  wr : List (BitVec 64 × BitVec 64)

/-- Newest logged write to `a`, else the initial memory. -/
def readLog : List (BitVec 64 × BitVec 64) → (BitVec 64 → BitVec 64) → BitVec 64 → BitVec 64
  | [], m, a => m a
  | (b, v) :: r, m, a => if b = a then v else readLog r m a

theorem readLog_hit {b a v : BitVec 64} {r m} (h : b = a) : readLog ((b, v) :: r) m a = v := by
  simp [readLog, h]
theorem readLog_miss {b a v : BitVec 64} {r m} (h : b ≠ a) :
    readLog ((b, v) :: r) m a = readLog r m a := by
  simp [readLog, h]

def St.read (s : St) (a : BitVec 64) : BitVec 64 := readLog s.wr s.mem a

inductive I where
  | swapgs | storeGs (off : Nat) (src : Nat) | loadGs (dst : Nat) (off : Nat)
  | test (r : Nat) | jz (rel : Nat) | cr3 (r : Nat) | push (r : Nat) | pop (r : Nat)
  | mov (dst src : Nat) | andRsp16 | cld | call | addRsp8 | sysret
  | cli | lea (dst base disp : Nat) | load (dst base disp : Nat) | movImm32 (dst imm : Nat)
  | repMovsq | iret
  | testMem (d imm : Nat) | loadSp (dst d : Nat) | readCr3 (r : Nat) | testEaxImm (imm : Nat)
  | jnz (rel : Nat) | jmp (rel : Nat) | cmpRip0 (d : Nat) | clac
  | xchgRaxSp | subRsp (imm : Nat) | fxsaveSp | fxrstorSp | fxrstorRip (d : Nat) | testEax
  deriving DecidableEq, Repr

def disp32 (a b c d : Nat) : Nat := a + 256 * b + 65536 * c + 16777216 * d

/-- Decode one instruction: only the exact forms in this stub. RSP is never a
push/pop operand. Returns the instruction and its length. -/
def decode1 : List Nat → Option (I × Nat)
  | 0x0F :: 0x01 :: 0xF8 :: _ => some (.swapgs, 3)
  | 0x65 :: 0x48 :: 0x89 :: 0x24 :: 0x25 :: a :: b :: c :: d :: _ =>
      some (.storeGs (disp32 a b c d) 4, 9)
  | 0x65 :: 0x48 :: 0x8B :: 0x24 :: 0x25 :: a :: b :: c :: d :: _ =>
      some (.loadGs 4 (disp32 a b c d), 9)
  | 0x48 :: 0x85 :: m :: _ =>
      if m / 64 = 3 ∧ m % 8 = m / 8 % 8 then some (.test (m % 8), 3) else none
  | 0x74 :: r :: _ => if r < 128 then some (.jz r, 2) else none
  | 0x0F :: 0x22 :: m :: _ =>
      if m / 64 = 3 ∧ m / 8 % 8 = 3 then some (.cr3 (m % 8), 3) else none
  | 0x48 :: 0x8D :: m :: d :: _ =>
      if m / 64 = 1 ∧ m % 8 ≠ 4 ∧ d < 128 then some (.lea (m / 8 % 8) (m % 8) d, 4) else none
  | 0x48 :: 0x8B :: m :: d :: e :: _ =>
      if m / 64 = 1 ∧ m % 8 = 4 then
        (if d = 0x24 ∧ e < 128 then some (.loadSp (m / 8 % 8) e, 5) else none)
      else if m / 64 = 1 ∧ d < 128 then some (.load (m / 8 % 8) (m % 8) d, 4) else none
  | 0x48 :: 0xCF :: _ => some (.iret, 2)
  | 0xF3 :: 0x48 :: 0xA5 :: _ => some (.repMovsq, 3)
  | 0xB9 :: a :: b :: c :: d :: _ => some (.movImm32 1 (disp32 a b c d), 5)
  | 0xBE :: a :: b :: c :: d :: _ => some (.movImm32 6 (disp32 a b c d), 5)
  | 0xFA :: _ => some (.cli, 1)
  | 0x48 :: 0x87 :: 0x04 :: 0x24 :: _ => some (.xchgRaxSp, 4)
  | 0x48 :: 0x81 :: 0xEC :: a :: b :: c :: d :: _ => if d < 128 then some (.subRsp (disp32 a b c d), 7) else none
  | 0x48 :: 0x0F :: 0xAE :: 0x04 :: 0x24 :: _ => some (.fxsaveSp, 5)
  | 0x48 :: 0x0F :: 0xAE :: 0x0C :: 0x24 :: _ => some (.fxrstorSp, 5)
  | 0x48 :: 0x0F :: 0xAE :: 0x0D :: a :: b :: c :: d :: _ => some (.fxrstorRip (disp32 a b c d), 8)
  | 0x85 :: 0xC0 :: _ => some (.testEax, 2)
  | 0x75 :: r :: _ => if r < 128 then some (.jnz r, 2) else none
  | 0xF6 :: 0x44 :: 0x24 :: d :: imm :: _ =>
      if d % 8 = 0 ∧ d < 128 then some (.testMem d imm, 5) else none
  | 0x48 :: 0xF7 :: 0x44 :: 0x24 :: d :: a :: b :: c :: e :: _ =>
      if d % 8 = 0 ∧ d < 128 ∧ e < 128 then some (.testMem d (disp32 a b c e), 9) else none
  | 0x0F :: 0x20 :: m :: _ =>
      if m / 64 = 3 ∧ m / 8 % 8 = 3 then some (.readCr3 (m % 8), 3) else none
  | 0xA9 :: a :: b :: c :: d :: _ => some (.testEaxImm (disp32 a b c d), 5)
  | 0x0F :: 0x85 :: a :: b :: c :: d :: _ => if d < 128 then some (.jnz (disp32 a b c d), 6) else none
  | 0x0F :: 0x84 :: a :: b :: c :: d :: _ => if d < 128 then some (.jz (disp32 a b c d), 6) else none
  | 0xEB :: r :: _ => if r < 128 then some (.jmp r, 2) else none
  | 0x80 :: 0x3D :: a :: b :: c :: d :: 0 :: _ => some (.cmpRip0 (disp32 a b c d), 7)
  | 0x0F :: 0x01 :: 0xCA :: _ => some (.clac, 3)
  | 0x48 :: 0x89 :: m :: _ =>
      if m / 64 = 3 then some (.mov (m % 8) (m / 8 % 8), 3) else none
  | 0x48 :: 0x83 :: 0xE4 :: 0xF0 :: _ => some (.andRsp16, 4)
  | 0x48 :: 0x83 :: 0xC4 :: 0x08 :: _ => some (.addRsp8, 4)
  | 0x48 :: 0x0F :: 0x07 :: _ => some (.sysret, 3)
  | 0xFC :: _ => some (.cld, 1)
  | 0xE8 :: _ :: _ :: _ :: _ :: _ => some (.call, 5)
  | 0x41 :: op :: _ =>
      if 0x50 ≤ op ∧ op ≤ 0x57 then some (.push (op - 0x50 + 8), 2)
      else if 0x58 ≤ op ∧ op ≤ 0x5F then some (.pop (op - 0x58 + 8), 2) else none
  | op :: _ =>
      if 0x50 ≤ op ∧ op ≤ 0x57 ∧ op ≠ 0x54 then some (.push (op - 0x50), 1)
      else if 0x58 ≤ op ∧ op ≤ 0x5F ∧ op ≠ 0x5C then some (.pop (op - 0x58), 1)
      else none
  | [] => none

inductive Stop where | call | sysret | iret | bad
  deriving DecidableEq

def rsp (s : St) := s.regs.get 4
def setRsp (s : St) (v : BitVec 64) : St := { s with regs := s.regs.set 4 v }

/-- `rep movsq` with DF = 0: copy RCX words from [RSI] to [RDI], one word at
a time through the write log (so overlapping spans are modelled faithfully). -/
@[irreducible] def movsq : Nat → St → St
  | 0, s => { s with regs := s.regs.set 1 0 }
  | n + 1, s =>
    let src := s.regs.get 6
    let dst := s.regs.get 7
    movsq n { s with wr := (dst, s.read src) :: s.wr,
                     regs := (s.regs.set 6 (src + 8)).set 7 (dst + 8) }

/-- Bulk copy log (newest first) of `n` words from `S` to `D`, reading `rd`. -/
def bulkLog : Nat → BitVec 64 → BitVec 64 → (BitVec 64 → BitVec 64) → List (BitVec 64 × BitVec 64)
  | 0, _, _, _ => []
  | n + 1, S, D, rd => bulkLog n (S + 8) (D + 8) rd ++ [(D, rd S)]

/-- Non-wrapping, non-overlapping `n`-word source and destination spans. -/
def Disj (S D : BitVec 64) (n : Nat) : Prop :=
  S.toNat + 8 * n < 2 ^ 64 ∧ D.toNat + 8 * n < 2 ^ 64 ∧
  (S.toNat + 8 * n ≤ D.toNat ∨ D.toNat + 8 * n ≤ S.toNat)

theorem bulkLog_congr : ∀ (n : Nat) (S D : BitVec 64) (r1 r2 : BitVec 64 → BitVec 64),
    (∀ k < n, r1 (S + BitVec.ofNat 64 (8 * k)) = r2 (S + BitVec.ofNat 64 (8 * k))) →
    bulkLog n S D r1 = bulkLog n S D r2
  | 0, _, _, _, _, _ => rfl
  | n + 1, S, D, r1, r2, h => by
    simp only [bulkLog]
    have h0 := h 0 (by omega)
    simp only [Nat.mul_zero, BitVec.add_zero] at h0
    rw [bulkLog_congr n (S + 8) (D + 8) r1 r2 ?_, h0]
    intro k hk
    have := h (k + 1) (by omega)
    have e : S + 8 + BitVec.ofNat 64 (8 * k) = S + BitVec.ofNat 64 (8 * (k + 1)) := by
      rw [BitVec.add_assoc]; congr 1; apply BitVec.eq_of_toNat_eq; simp; omega
    rw [e]; exact this

/-- `rep movsq` over disjoint spans is the bulk copy from the pre-state. -/
def bulk (n : Nat) (s : St) : St :=
  { s with wr := bulkLog n (s.regs.get 6) (s.regs.get 7) s.read ++ s.wr,
           regs := ((s.regs.set 6 (s.regs.get 6 + BitVec.ofNat 64 (8 * n))).set 7
                     (s.regs.get 7 + BitVec.ofNat 64 (8 * n))).set 1 0 }

theorem movsq_bulk : ∀ (n : Nat) (s : St), Disj (s.regs.get 6) (s.regs.get 7) n → movsq n s = bulk n s
  | 0, ⟨⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _⟩, _, _, _, _, _, _, _, _, _, _, _, _, _⟩, _ => by
    simp [movsq, bulk, bulkLog, Regs.get, Regs.set]
  | n + 1, s, hd => by
    obtain ⟨⟨r0, r1, r2, r3, r4, r5, S, D, r8, r9, r10, r11, r12, r13, r14, r15⟩,
      gs, kgs, cr3, zf, df, ifl, ac, glob, fx, fxl, fxc, mem, wr⟩ := s
    simp only [Regs.get] at hd
    obtain ⟨hs, hdn, hor⟩ := hd
    have hS8 : (S + 8).toNat = S.toNat + 8 := by simp [BitVec.toNat_add]; omega
    have hD8 : (D + 8).toNat = D.toNat + 8 := by simp [BitVec.toNat_add]; omega
    rw [movsq]
    simp only [Regs.get, Regs.set]
    rw [movsq_bulk n _ (by simp only [Regs.get, Regs.set, Disj]; omega)]
    simp only [bulk, bulkLog, Regs.get, Regs.set, St.mk.injEq, Regs.mk.injEq, List.append_assoc,
      List.singleton_append, true_and, and_true]
    refine ⟨⟨?_, ?_⟩, ?_⟩
    · rw [BitVec.add_assoc]; congr 1; apply BitVec.eq_of_toNat_eq; simp; omega
    · rw [BitVec.add_assoc]; congr 1; apply BitVec.eq_of_toNat_eq; simp; omega
    · congr 1
      apply bulkLog_congr
      intro k hk
      simp only [St.read, readLog]
      split
      · rename_i heq
        have := congrArg BitVec.toNat heq
        simp [BitVec.toNat_add] at this
        omega
      · rfl

/-- Execute one decoded instruction: `.inl` = continue at relative offset,
`.inr` = stopped. Unknown semantics never arise (decoder is total over `I`). -/
def exec (s : St) : I → St ⊕ Stop
  | .swapgs => .inl { s with gs := s.kgs, kgs := s.gs }
  | .storeGs off src => .inl { s with wr := (s.gs + BitVec.ofNat 64 off, s.regs.get src) :: s.wr }
  | .loadGs dst off => .inl { s with regs := s.regs.set dst (s.read (s.gs + BitVec.ofNat 64 off)) }
  | .test r => .inl { s with zf := decide (s.regs.get r = 0) }
  | .jz _ => .inl s
  | .cr3 r => .inl { s with cr3 := s.regs.get r }
  | .push r => .inl { setRsp s (rsp s - 8) with wr := (rsp s - 8, s.regs.get r) :: s.wr }
  | .pop r => .inl { s with regs := (s.regs.set 4 (rsp s + 8)).set r (s.read (rsp s)) }
  | .mov d r => .inl { s with regs := s.regs.set d (s.regs.get r) }
  | .andRsp16 => .inl (setRsp s (rsp s &&& 0xFFFFFFFFFFFFFFF0#64))
  | .addRsp8 => .inl (setRsp s (rsp s + 8))
  | .cld => .inl { s with df := false }
  | .call => .inr .call
  | .sysret => .inr .sysret
  | .iret => .inr .iret
  | .cli => .inl { s with ifl := false }
  | .testMem d imm => .inl { s with zf := decide (s.read (rsp s + BitVec.ofNat 64 d) &&& BitVec.ofNat 64 imm = 0) }
  | .loadSp dst d => .inl { s with regs := s.regs.set dst (s.read (rsp s + BitVec.ofNat 64 d)) }
  | .readCr3 r => .inl { s with regs := s.regs.set r s.cr3 }
  | .testEaxImm imm => .inl { s with zf := decide (s.regs.get 0 &&& BitVec.ofNat 64 imm = 0) }
  | .jnz _ => .inl s
  | .jmp _ => .inl s
  | .cmpRip0 d => .inl { s with zf := s.glob d }
  | .clac => .inl { s with ac := false }
  | .xchgRaxSp => .inl { s with regs := s.regs.set 0 (s.read (rsp s)), wr := (rsp s, s.regs.get 0) :: s.wr }
  | .subRsp imm => .inl (setRsp s (rsp s - BitVec.ofNat 64 imm))
  | .fxsaveSp => .inl { s with fxlog := (rsp s, s.fx) :: s.fxlog }
  | .fxrstorSp => .inl { s with fx := readLog s.fxlog (fun _ => 0) (rsp s) }
  | .fxrstorRip d => .inl { s with fx := s.fxc d }
  | .testEax => .inl { s with zf := decide (s.regs.get 0 &&& 0xFFFFFFFF#64 = 0) }
  | .lea d b disp => .inl { s with regs := s.regs.set d (s.regs.get b + BitVec.ofNat 64 disp) }
  | .load d b disp => .inl { s with regs := s.regs.set d (s.read (s.regs.get b + BitVec.ofNat 64 disp)) }
  | .movImm32 d imm => .inl { s with regs := s.regs.set d (BitVec.ofNat 64 imm) }
  | .repMovsq => if s.df then .inr .bad else .inl (movsq (s.regs.get 1).toNat s)

/-- Linear sweep: every byte must decode; returns (offset, insn, length). -/
def decodeAll : Nat → List Nat → Nat → Option (List (Nat × I × Nat))
  | 0, _, _ => none
  | fuel + 1, code, pc =>
    if pc = code.length then some [] else
    match decode1 (code.drop pc) with
    | none => none
    | some (i, len) => (decodeAll fuel code (pc + len)).map ((pc, i, len) :: ·)

/-- Execute a decoded program. A taken `jz` must land exactly on a decoded
instruction boundary ahead; the run must stop at the final instruction. -/
def runP : Nat → List (Nat × I × Nat) → St → Option (Stop × St)
  | 0, _, _ => none
  | _, [], _ => none
  | fuel + 1, (pc, i, len) :: rest, s =>
    match exec s i with
    | .inr k => if rest = [] ∧ k ≠ .bad then some (k, s) else none
    | .inl s' =>
      match i with
      | .jz rel => if s.zf then jumpTo fuel rest (pc + len + rel) s' else runP fuel rest s'
      | .jnz rel => if s.zf then runP fuel rest s' else jumpTo fuel rest (pc + len + rel) s'
      | .jmp rel => jumpTo fuel rest (pc + len + rel) s'
      | _ => runP fuel rest s'
  where
  /-- A taken branch must land exactly on a decoded boundary ahead. -/
  jumpTo (fuel : Nat) (rest : List (Nat × I × Nat)) (t : Nat) (s' : St) : Option (Stop × St) :=
    let r := rest.dropWhile (·.1 < t)
    if (r.head?.map (·.1)) = some t then runP fuel r s' else none

theorem sub_sub' (k a b : BitVec 64) : k - a - b = k - (a + b) := by bv_omega
theorem sub_add' (k a b : BitVec 64) : k - a + b = k - (a - b) := by bv_omega
/-- Address normal form `base ± small constant` (side conditions on literals). -/
theorem sub_add_le (k a b : BitVec 64) (_h : b ≤ a) : k - a + b = k - (a - b) := by bv_omega
theorem sub_add_ge (k a b : BitVec 64) (_h : a ≤ b) : k - a + b = k + (b - a) := by bv_omega
theorem add_sub_le (k a b : BitVec 64) (_h : b ≤ a) : k + a - b = k + (a - b) := by bv_omega
theorem add_sub_ge (k a b : BitVec 64) (_h : a ≤ b) : k + a - b = k - (b - a) := by bv_omega
theorem sub_eq_sub (k a b : BitVec 64) : (k - a = k - b) ↔ a = b := by constructor <;> intro h <;> bv_omega
theorem sub_eq_add (k a b : BitVec 64) : (k - a = k + b) ↔ a + b = 0 := by constructor <;> intro h <;> bv_omega
theorem add_eq_sub (k a b : BitVec 64) : (k + a = k - b) ↔ a + b = 0 := by constructor <;> intro h <;> bv_omega
theorem sub_eq_self (k a : BitVec 64) : (k - a = k) ↔ a = 0 := by constructor <;> intro h <;> bv_omega

/-- Index of register `r` in the frame field list. -/
def slotOf : List Nat → Nat → Option Nat
  | [], _ => none
  | x :: xs, r => if x = r then some 0 else (slotOf xs r).map (· + 1)

/-- Frame write log (newest first) after pushing `fields` (lowest slot first). -/
def frameLog (f : BitVec 64) (fields : List Nat) (g : Regs) : List (BitVec 64 × BitVec 64) :=
  (fields.zipIdx.map fun (r, k) => (f + BitVec.ofNat 64 (8 * k), g.get r))

/-- Entry prologue contract over the linked bytes `code` (swapgs .. call).
`fields` is the `SyscallFrame` field order (lowest address first) as register
numbers. Starting with any registers, user GS.base `ugs`, slot address `kgs`
in IA32_KERNEL_GS_BASE, any CR3/flags/memory: the stub stops at the `call`
with GS swapped, the frame at `f = gs:[0] - 120` holding every user GPR in its
named slot, user RSP saved at `gs:[8]` (the only other write, made first),
CR3 = `gs:[48]` unless 0, RBP = RDI = f, RSP = f rounded down to 16, DF = 0.
All other registers keep their user values. -/
def entryContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (g : Regs) (ugs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64) (fxc : Nat → BitVec 64) (mem : BitVec 64 → BitVec 64),
    let f := mem kgs - 120
    let kcr3 := mem (kgs + 48)
    runP 200 prog ⟨g, ugs, kgs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ =
      some (.call,
        ⟨((g.set 4 (f &&& 0xFFFFFFFFFFFFFFF0#64)).set 5 f).set 7 f,
         kgs, ugs, (if kcr3 = 0 then cr3 else kcr3), decide (kcr3 = 0), false, ifl, ac, glob, fx, [], fxc, mem,
         frameLog f fields g ++ [(kgs + 8, g.r4)]⟩)

/-- Return-path contract over the linked bytes `code` (after the call ..
sysretq). On return from Rust, RBP = frame `f` and GS.base = slot `kgs`
(callee-saved / Rust never swaps GS); memory is whatever the callee left.
The stub ends in 64-bit `sysretq` with RAX = dispatch result, every other GPR
but RSP from its named slot, RSP = `gs:[8]`, CR3 = `gs:[56]` unless 0, the
GS pair swapped back, DF untouched, and no memory write. -/
def exitContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (g : Regs) (kgs ugs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64) (fxc : Nat → BitVec 64) (mem : BitVec 64 → BitVec 64),
    let f := g.r5
    let ucr3 := mem (kgs + 56)
    runP 200 prog ⟨g, kgs, ugs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ =
      some (.sysret,
        ⟨Regs.ofFn (fun r =>
            if r = 0 then g.r0 else if r = 4 then mem (kgs + 8)
            else match slotOf fields r with
              | some k => mem (f + BitVec.ofNat 64 (8 * k))
              | none => g.get r),
         ugs, kgs, (if ucr3 = 0 then cr3 else ucr3), decide (ucr3 = 0), df, ifl, ac, glob, fx, [], fxc, mem, []⟩)

/-- `iret_resume(img, e)` contract over its linked bytes. RDI = `img` (a
`PreemptFrame`: 15 GPR words in `fields` order, then the 5-word iret frame),
RSI = `e` (`EntryCpu`). Premises: neither span wraps and `img` does not overlap
`e.exit` (`e + 64 .. e + 224`). The stub ends in `iretq` with IF = 0, GS
untouched, CR3 = `e.ucr3` (`[e+56]`) unless 0, every GPR but RSP equal to its
`img` slot, RSP at the copied iret frame in `e.exit` whose 5 words equal
`img`'s, and every memory write inside `e.exit`. -/
def iretContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (g : Regs) (gs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64) (fxc : Nat → BitVec 64) (mem : BitVec 64 → BitVec 64),
    let img := g.r7
    let e := g.r6
    img.toNat + 160 < 2 ^ 64 → e.toNat + 224 < 2 ^ 64 →
    (img.toNat + 160 ≤ e.toNat + 64 ∨ e.toNat + 224 ≤ img.toNat) →
    ∃ s, runP 200 prog ⟨g, gs, kgs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ = some (.iret, s) ∧
      s.ifl = false ∧ s.gs = gs ∧ s.kgs = kgs ∧
      s.cr3 = (if mem (e + 56) = 0 then cr3 else mem (e + 56)) ∧
      rsp s = e + 184 ∧
      (∀ k ∈ fields.zipIdx, s.regs.get k.1 = mem (img + BitVec.ofNat 64 (8 * k.2))) ∧
      (∀ k ∈ [0, 1, 2, 3, 4], s.read (e + 184 + BitVec.ofNat 64 (8 * k)) =
          mem (img + 120 + BitVec.ofNat 64 (8 * k))) ∧
      (∀ w ∈ s.wr, (w.1 - (e + 64)).toNat < 160)

/-- Interrupt-gate entry from Ring 3 (`isr_*` with no error code), up to the
first `call` into Rust. RSP = `T` points at the hardware frame (RIP, CS,
RFLAGS, RSP, SS) with the KPTI slot block above it (`[T+40]` kernel CR3).
If the saved CS has RPL ≠ 0: CR3 := `[T+40]` unless 0, every GPR saved in its
`fields` slot at `T - 120`, RBP = frame, RSP 16-aligned, DF = 0, AC cleared or
kept, GS/IF untouched, every other GPR unchanged, and all writes below `T`. -/
def trapEntryContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (g : Regs) (gs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64) (fxc : Nat → BitVec 64)
    (mem : BitVec 64 → BitVec 64),
    let T := g.r4
    let kcr3 := mem (T + 40)
    mem (T + 8) &&& 3 ≠ 0 → 128 ≤ T.toNat → T.toNat + 64 < 2 ^ 64 →
    ∃ s, runP 200 prog ⟨g, gs, kgs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ = some (.call, s) ∧
      s.cr3 = (if kcr3 = 0 then cr3 else kcr3) ∧ s.df = false ∧ (s.ac = ac ∨ s.ac = false) ∧
      s.gs = gs ∧ s.kgs = kgs ∧ s.ifl = ifl ∧ s.mem = mem ∧
      rsp s = (T - 120) &&& 0xFFFFFFFFFFFFFFF0#64 ∧ s.regs.get 5 = T - 120 ∧
      (∀ r ∈ [0, 1, 2, 3, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], s.regs.get r = g.get r) ∧
      (∀ k ∈ fields.zipIdx, s.read (T - 120 + BitVec.ofNat 64 (8 * k.2)) = g.get k.1) ∧
      (∀ w ∈ s.wr, (w.1 - (T - 120)).toNat < 120)

/-- Between two Rust calls: only RDI := RBP (the frame pointer argument). -/
def trapMidContract (code : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (s : St), runP 200 prog s = some (.call, { s with regs := s.regs.set 7 (s.regs.get 5) })

/-- Interrupt exit after the last Rust call (RBP = frame `f`, callee-saved):
every GPR reloaded from its `fields` slot, RSP = `T = f + 120` at the iret
frame (unchanged), CR3 := `[T+48]` iff the frame's CS has RPL ≠ 0 and it is
nonzero, flags/GS untouched, ending in `iretq`; the only write is the
scratch push at `f + 112` (the dead RAX slot). -/
def trapExitContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 200 code 0 = some prog ∧
  ∀ (g : Regs) (gs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64) (fxc : Nat → BitVec 64)
    (mem : BitVec 64 → BitVec 64),
    let f := g.r5
    let T := f + 120
    f.toNat + 184 < 2 ^ 64 →
    ∃ s, runP 200 prog ⟨g, gs, kgs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ = some (.iret, s) ∧
      s.cr3 = (if mem (T + 8) &&& 3 ≠ 0 ∧ mem (T + 48) ≠ 0 then mem (T + 48) else cr3) ∧
      s.df = df ∧ s.ac = ac ∧ s.gs = gs ∧ s.kgs = kgs ∧ s.ifl = ifl ∧ rsp s = T ∧
      (∀ k ∈ fields.zipIdx, s.regs.get k.1 = mem (f + BitVec.ofNat 64 (8 * k.2))) ∧
      (∀ k ∈ [0, 1, 2, 3, 4], s.read (T + BitVec.ofNat 64 (8 * k)) = mem (T + BitVec.ofNat 64 (8 * k))) ∧
      (∀ w ∈ s.wr, w.1 = f + 112)

/-- `user_trap_asm!(err)` entry (exception with error code, e.g. #PF) from
Ring 3, up to the `call user_trap`. RSP = `T` points at the error code; the
hardware frame is at `T + 8` (CS at `T + 16`), KPTI slots at `T + 48/56`.
CR3 := `[T+48]` unless 0; the user RAX replaces the error code and all 15 GPRs
form the frame at `f = T - 112`; RDI = RBP = f, RDX = RAX = error code,
RSI = vector, RCX = RSP = 16-aligned f minus 512 (the FXSAVE area), where the
user FX state is saved; FX = the kernel reset image; DF = 0; GS/IF untouched;
writes only inside the frame. -/
def userTrapEntryContract (code fields : List Nat) (vec : Nat) : Prop :=
  ∃ prog, decodeAll 300 code 0 = some prog ∧
  ∀ (g : Regs) (gs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64)
    (fxc : Nat → BitVec 64) (mem : BitVec 64 → BitVec 64),
    let T := g.r4
    let kcr3 := mem (T + 48)
    let f := T - 112
    mem (T + 16) &&& 3 ≠ 0 → 1024 ≤ T.toNat → T.toNat + 64 < 2 ^ 64 →
    ∃ s, runP 300 prog ⟨g, gs, kgs, cr3, zf, df, ifl, ac, glob, fx, [], fxc, mem, []⟩ = some (.call, s) ∧
      s.cr3 = (if kcr3 = 0 then cr3 else kcr3) ∧ s.df = false ∧ (s.ac = ac ∨ s.ac = false) ∧
      s.gs = gs ∧ s.kgs = kgs ∧ s.ifl = ifl ∧ s.mem = mem ∧
      s.regs.get 5 = f ∧ s.regs.get 7 = f ∧ s.regs.get 0 = mem T ∧ s.regs.get 2 = mem T ∧
      s.regs.get 6 = BitVec.ofNat 64 vec ∧
      rsp s = (f &&& 0xFFFFFFFFFFFFFFF0#64) - 512 ∧ s.regs.get 1 = rsp s ∧
      (∃ d, s.fx = fxc d) ∧ s.fxlog = [(rsp s, fx)] ∧
      (∀ r ∈ [3, 8, 9, 10, 11, 12, 13, 14, 15], s.regs.get r = g.get r) ∧
      (∀ k ∈ fields.zipIdx, s.read (f + BitVec.ofNat 64 (8 * k.2)) = g.get k.1) ∧
      (∀ w ∈ s.wr, (w.1 - f).toNat < 120)

/-- `user_trap_asm!` exit after `call user_trap` (RBP = frame `f`, RSP = the
FXSAVE area, FXSAVE log `L` as the callee left it): if the call returned 0 in
EAX the FX state is reloaded from the area, otherwise (a new image installed by
Rust) kept; every GPR is reloaded from its slot, RSP = `f + 120` at the
hardware frame, CR3 := `[f+168]` iff that frame's CS is Ring 3 and the slot is
nonzero; only the dead RAX slot is written; ends in `iretq`. -/
def userTrapExitContract (code fields : List Nat) : Prop :=
  ∃ prog, decodeAll 300 code 0 = some prog ∧
  ∀ (g : Regs) (gs kgs cr3 : BitVec 64) (zf df ifl ac : Bool) (glob : Nat → Bool) (fx : BitVec 64)
    (L : List (BitVec 64 × BitVec 64)) (fxc : Nat → BitVec 64) (mem : BitVec 64 → BitVec 64),
    let f := g.r5
    let T := f + 120
    f.toNat + 184 < 2 ^ 64 →
    ∃ s, runP 300 prog ⟨g, gs, kgs, cr3, zf, df, ifl, ac, glob, fx, L, fxc, mem, []⟩ = some (.iret, s) ∧
      s.fx = (if g.r0 &&& 0xFFFFFFFF#64 = 0 then readLog L (fun _ => 0) g.r4 else fx) ∧
      s.cr3 = (if mem (T + 8) &&& 3 ≠ 0 ∧ mem (T + 48) ≠ 0 then mem (T + 48) else cr3) ∧
      s.df = df ∧ s.ac = ac ∧ s.gs = gs ∧ s.kgs = kgs ∧ s.ifl = ifl ∧ rsp s = T ∧
      (∀ k ∈ fields.zipIdx, s.regs.get k.1 = mem (f + BitVec.ofNat 64 (8 * k.2))) ∧
      (∀ k ∈ [0, 1, 2, 3, 4], s.read (T + BitVec.ofNat 64 (8 * k)) = mem (T + BitVec.ofNat 64 (8 * k))) ∧
      (∀ w ∈ s.wr, w.1 = f + 112)

end SyscallStub
