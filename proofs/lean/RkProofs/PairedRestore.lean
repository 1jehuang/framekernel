import RkProofs.HandbackNative
import RkProofs.FormMigration

namespace LeaseMigration
open FormLang FormLang.Sys FormLang.Isa FormLang.Backend.X64 FormLang.Experiments.LeaseHandback

structure Input (s : MSt) (t : XSt) : Prop where
  sp : X86.KBASE + 48 ≤ t.r RSP
  regs : ∀ r q, homeO r = some q → t.r q = s.regs r
  words : ∀ r q, homeO r = some q → s.regs r < W
  mem : ∀ a, Win (wEnv 0 t) a → t.m.mem (0 + 8 * a - X86.KBASE) = s.mem a
  mw : ∀ a, Win (wEnv 0 t) a → s.mem a < W

def returnsAtRet (t u : XSt) := ∃ pc n, XSteps body 0 t pc u n ∧ fetchX body pc = some .ret

def selectOwner (target reply : Nat) (rs : List (Nat × Nat)) (cpu tid : Nat) :=
  if target = reply then selectRecord rs cpu tid else none

/-- Two independent executions of the same wrapper, with coherent reply
    identity. Target is the actual borrowed process PID word, not the map key.
    Correspondence of snapshots and the split at the selected record are premises. -/
theorem pairedRestore (life serial : MSt) (x y : XSt) (a : Input life x) (b : Input serial y)
    (samePid : serial.regs 3 = life.regs 3) (sameTid : serial.regs 5 = life.regs 5)
    (target cpu : Nat) (pre post : List (Nat × Nat)) (record : Nat × Nat)
    (history : Reachable (pre ++ record :: post)) :
    ∃ u v, returnsAtRet x u ∧ returnsAtRet y v ∧ u.r 0 = result life ∧ v.r 0 = result serial ∧
      (u.r 0 = 1 → v.r 0 = 1 →
        selectOwner target (life.regs 3) (pre ++ record :: post) cpu (life.regs 5) = some record →
        target = life.regs 2 ∧ target = serial.regs 2 ∧
        record = (cpu, life.regs 4) ∧ record = (cpu, serial.regs 4) ∧
        life.regs 0 = life.regs 1 ∧ serial.regs 0 = serial.regs 1 ∧
        Reachable (survivors pre post) ∧ cpu ∉ (survivors pre post).map Prod.fst ∧
        serial.regs 4 ∉ (survivors pre post).map Prod.snd) := by
  obtain ⟨p,u,n,run,ret,_,_,rax,ok,_⟩ := nativeDecision life x (some (life.regs 2, life.regs 4)) rfl a.sp a.regs a.words a.mem a.mw
  obtain ⟨q,v,m,run',ret',_,_,raxSerial,ok',_⟩ := nativeDecision serial y (some (serial.regs 2, serial.regs 4)) rfl b.sp b.regs b.words b.mem b.mw
  refine ⟨u,v,⟨p,n,run,ret⟩,⟨q,m,run',ret'⟩,rax,raxSerial,?_⟩
  intro yes fresh found
  have pl := (ok.mp yes).2.2
  have ps := (ok'.mp fresh).2.2
  simp only [Option.some.injEq, Prod.mk.injEq] at pl ps
  unfold selectOwner at found
  split at found <;> rename_i eq
  · have l := rax.symm.trans yes
    have r := raxSerial.symm.trans fresh
    obtain ⟨hl, hs, el, es⟩ := selected_owner life serial _ cpu record l r sameTid found
    exact ⟨by omega, by omega, hl, hs, el, es,
      reachable_retire life serial pre post cpu record l r sameTid history found⟩
  · contradiction
end LeaseMigration
