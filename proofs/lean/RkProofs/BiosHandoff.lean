import Std

/-! BIOS entry, restricted instruction semantics (not an x86 emulator).
The table loops are summarized only on the projection used here: their stores
must supply valid translations, and they do not touch EDI/ESI/ESP. The two
push/pop pairs save/restore 32-bit words on a valid nonaliasing legacy stack.
The caller supplies arbitrary upper halves on entry to the 64-bit stub. This
is intentionally *not* the long-mode zero extension rule for legacy writes.
Faults, asynchronous events, descriptor caches/bases, microcode, relocated
instruction bytes and the behavior of Rust after CALL are not verified here. -/
namespace BiosHandoff

abbrev W := BitVec 32
abbrev Q := BitVec 64

structure Platform where
  /-- CPL0 protected 32-bit flat segments, interrupts/events under control,
  paging off, legal initial CR/MSR state and no conflicting CR4 modes. -/
  legacyEntry : Bool
  /-- Writable nonaliasing tables/stack, supported extended CPUID leaf. -/
  setupMemory : Bool
  /-- CR3 format/alignment, PAE/SSE controls supported, EFER MSR, LM/NX
  supported and all preserved control bits legal for these writes. -/
  legalControls : Bool
  /-- Selected tables valid, A20 enabled, all live addresses correctly mapped. -/
  translations : Bool
  /-- GDTR operand accessible, limit 23, present ring-0 64-bit code at 8
  (L=1,D=0) and writable data at 16, correctly relocated targets. -/
  descriptors : Bool
  /-- Aligned stack return slot canonical/writable, code mapped/executable. -/
  callMemory : Bool

structure Input where
  (magic mbi cr0 cr4 eferLo eferHi root : W)
  (diHi siHi : W)
  (stack retAddr biosMain : Q)

inductive Mode where
  | protected32 | compat32 | long64
  deriving DecidableEq

structure Output where
  (mode : Mode)
  (rip : Q)
  (cr3 cr4 cr0 eferLo eferHi : W)
  (cs ds es ss fs gs : Nat)
  (irqEnabled direction : Bool)
  (rdi rsi rsp : Q)
  /-- Address/value of CALL's 8-byte store. -/
  returnSlot : Q × Q

/-- CLI/CLD through the near CALL. State dependencies appear as successive
bindings; unobservable temps (including CPUID's clobbered EAX..EDX) are
elided. `none` means no successful modeled handoff, not a specific trap. -/
def run (p : Platform) (i : Input) : Option Output := do
  guard p.legacyEntry
  let irqEnabled := false
  let direction := false
  let edi := i.magic
  let esi := i.mbi
  guard p.setupMemory
  let pushed := [esi, edi] -- push edi; push esi (top first)
  let esi :: edi :: _ := pushed | none
  guard p.legalControls
  let eax := i.root
  let cr3 := eax
  let eax := i.cr4
  let eax := eax ||| 0x20
  let eax := eax ||| 0x600
  let cr4 := eax
  let (edx, eax) := (i.eferHi, i.eferLo) -- ECX = IA32_EFER; RDMSR
  let eax := eax ||| 0x900
  let (eferHi, eferLo) := (edx, eax) -- writable EFER image before LMA activation
  let eax := i.cr0
  let eax := eax &&& 0xfffffffb
  let eax := eax ||| 0x80010003
  let cr0 := eax
  -- On the CR0 write, PG+PE with PAE and LME activates IA-32e; the
  -- old 32-bit CS still runs in compatibility mode until the far jump.
  let active := (cr0 &&& 0x80000001 == 0x80000001) &&
    (cr4 &&& 0x20 == 0x20) && (eferLo &&& 0x100 == 0x100)
  let mode := if active then Mode.compat32 else Mode.protected32
  guard p.translations
  guard p.descriptors -- LGDT before ljmp ptr16:32
  let cs := 8
  let mode := if mode == Mode.compat32 then Mode.long64 else mode
  guard (mode == Mode.long64) -- only then decode the .code64 tail
  let ax := 16
  let (ds, es, ss) := (ax, ax, ax)
  let ax := 0
  let (fs, gs) := (ax, ax)
  let rsp := i.stack &&& 0xfffffffffffffff0
  let rdi := i.diHi ++ edi
  let rsi := i.siHi ++ esi
  -- .code64 self-moves: truncate then zero extend, not a 64-bit identity.
  let rdi := (rdi.setWidth 32).setWidth 64
  let rsi := (rsi.setWidth 32).setWidth 64
  guard p.callMemory
  let rsp := rsp - 8
  return ⟨mode, i.biosMain, cr3, cr4, cr0, eferLo, eferHi, cs, ds, es, ss, fs, gs,
    irqEnabled, direction, rdi, rsi, rsp, (rsp, i.retAddr)⟩

private theorem forceMask (x mask wanted : W) (h : mask &&& wanted = wanted) :
    (x ||| mask) &&& wanted = wanted := by
  apply BitVec.eq_of_getLsbD_eq
  intro i _
  have b := congrArg (fun w : W => w.getLsbD i) h
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_or] at *
  cases x.getLsbD i <;> cases h₁ : mask.getLsbD i <;> cases h₂ : wanted.getLsbD i <;> simp_all

/-- Concrete register masks imply the hardware activation prerequisites,
independently of initial values of bits not touched by the instructions. -/
theorem activates (a b c : W) :
    ((a &&& 0xfffffffb ||| 0x80010003) &&& 0x80000001 = 0x80000001) ∧
    ((b ||| 0x20 ||| 0x600) &&& 0x20 = 0x20) ∧
    ((c ||| 0x900) &&& 0x100 = 0x100) := by
  refine ⟨forceMask _ _ _ (by decide), ?_, forceMask _ _ _ (by decide)⟩
  rw [BitVec.or_assoc]
  exact forceMask _ _ _ (by decide)

theorem align_call (sp : Q) : ((sp &&& 0xfffffffffffffff0) - 8) &&& 15 = 8 := by
  change _ &&& (BitVec.allOnes 4).setWidth (60+4) = _
  rw [BitVec.and_setWidth_allOnes 60 4 _, BitVec.sub_eq_add_neg, BitVec.setWidth_add _ _ (by decide), BitVec.setWidth_and]
  change (0#60 ++ ((sp.setWidth 4 &&& 0#4) + 8#4)) = 8#64
  rw [BitVec.and_zero]
  decide

theorem normalize (hi lo : W) : (((hi ++ lo).setWidth 32).setWidth 64) = lo.setWidth 64 := by rw [BitVec.setWidth_append_eq_right]

/-- Success is derived from independent platform conditions, not postulated.
`eferLo` denotes the WRMSR operand (LMA is a hardware-derived read-only bit).
CS=8 selects long-mode code under the descriptor hypothesis. -/
theorem handoff (p : Platform) (i : Input)
    (h₁ : p.legacyEntry) (h₂ : p.setupMemory) (h₃ : p.legalControls)
    (h₄ : p.translations) (h₅ : p.descriptors) (h₆ : p.callMemory) :
    let rsp := (i.stack &&& 0xfffffffffffffff0) - 8
    run p i = some ⟨Mode.long64, i.biosMain, i.root, i.cr4 ||| 0x20 ||| 0x600,
      i.cr0 &&& 0xfffffffb ||| 0x80010003, i.eferLo ||| 0x900, i.eferHi,
      8, 16, 16, 16, 0, 0, false, false, i.magic.setWidth 64,
      i.mbi.setWidth 64, rsp, (rsp, i.retAddr)⟩ := by
  obtain ⟨ha, hb, hc⟩ := activates i.cr0 i.cr4 i.eferLo
  have hactive : ((i.cr0 &&& 0xfffffffb ||| 0x80010003) &&& 0x80000001 == 0x80000001) &&
      ((i.cr4 ||| 0x20 ||| 0x600) &&& 0x20 == 0x20) &&
      ((i.eferLo ||| 0x900) &&& 0x100 == 0x100) := by
    exact Bool.and_eq_true_iff.mpr ⟨Bool.and_eq_true_iff.mpr ⟨beq_iff_eq.mpr ha, beq_iff_eq.mpr hb⟩, beq_iff_eq.mpr hc⟩
  simp only [run, hactive, ↓reduceIte]
  simp [h₁, h₂, h₃, h₄, h₅, h₆, normalize, guard]


end BiosHandoff
