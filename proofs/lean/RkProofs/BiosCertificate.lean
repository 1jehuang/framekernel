import RkProofs.BiosBoot
import RkProofs.BiosModeCode
import RkProofs.BiosLoopCode
import RkProofs.BiosPrologue

/-! Final witness for one image extracted from PT_LOAD segments. `Valid` is
computed on the actual byte lists; it is not a hypothesis about CPU mode,
page contents, or the values of the output registers. -/
namespace BiosCertificate
open BiosImage

structure Elf where
  layout : Layout
  lo : Nat
  hi : Nat
  code32 : List Nat
  code64 : List Nat
  gdt : List Nat

def Elf.boot (x : Elf) : BiosBoot.Layout :=
  let l := x.layout
  ⟨x.lo,x.hi,l.entry,l.longEntry,l.gdt,l.gdtr,l.pml4,l.pdpt,l.pds,l.stack,l.top,l.main,l.longEntry+42⟩

def Elf.Valid (x : Elf) : Prop :=
  layoutOK x.layout = true ∧ x.boot.Valid ∧ x.code32 = entry32 x.layout ∧
  x.code64 = entry64 x.layout ∧ x.gdt = descriptors x.layout

instance (x : Elf) : Decidable x.Valid := by unfold Elf.Valid; infer_instance

/-- The instruction streams at the mode switch and the Rust call *encode* the
operations whose execution produces these registers and return-slot contents.
CPUID's feature bit is quantified over both outcomes. All image addresses and
the zero-extended Multiboot info pointer translate identically. -/
theorem handoff (x : Elf) (ok : x.Valid) (huge : Bool) (e : BiosBoot.Environment)
    (ready : e.Ready) (i : BiosHandoff.Input) :
    x.code32.drop 210 = (BiosModeCode.protectedOps x.layout).flatMap BiosModeCode.encode ∧
    x.code64 = (BiosModeCode.longOps x.layout).flatMap BiosModeCode.encode ++ [0xf4,0xeb,0xfd] ∧
    x.gdt = descriptors x.layout ∧
    (let o := BiosModeCode.execute x.layout i
     o.mode = .long64 ∧ o.rip = BitVec.ofNat 64 x.layout.main ∧ o.cr3 = BiosPaging.asW x.layout.pml4 ∧
     o.rdi = i.magic.setWidth 64 ∧ o.rsi = i.mbi.setWidth 64 ∧ o.rsp &&& 15 = 8 ∧
     o.returnSlot = (BitVec.ofNat 64 (x.layout.top-8), BitVec.ofNat 64 (x.layout.longEntry+42))) ∧
    (∀ n, BiosBoot.InImage x.boot n → BiosBoot.walkLow x.boot huge (BitVec.ofNat 64 n) =
      some (BitVec.ofNat 64 n, BiosBoot.lowFlags (BitVec.ofNat 64 n))) ∧
    BiosBoot.walkLow x.boot huge (i.mbi.setWidth 64) =
      some (i.mbi.setWidth 64, BiosBoot.lowFlags (i.mbi.setWidth 64)) := by
  classical
  obtain ⟨hl,hb,h32,h64,hg⟩ := ok
  obtain ⟨⟨out,hout,mode,rip,cr3,rdi,rsi,slot,_,align⟩,mapped,mbi⟩ :=
    BiosBoot.composed_handoff x.boot hb huge e ready i
  obtain ⟨h₁,h₂,h₃,h₄,h₅,h₆⟩ := ready
  have tr : (BiosBoot.platform x.boot huge e).translations := by
    simp [BiosBoot.platform, h₄, show BiosBoot.LowIdentity x.boot huge from BiosBoot.low_walk _ hb huge]
  have ex := BiosModeCode.agreement x.layout hl (BiosBoot.platform x.boot huge e) i h₁ h₂ h₃ tr h₅ h₆
  have heq : (BiosModeCode.execute x.layout i).toOutput = out := Option.some.inj (ex.symm.trans hout)
  cases heq
  exact ⟨(congrArg (List.drop 210) h32).trans (BiosModeCode.protected_bytes _), h64.trans (BiosModeCode.long_bytes _), hg,
    ⟨mode,rip,cr3,rdi,rsi,align,slot⟩,mapped,mbi⟩

end BiosCertificate
