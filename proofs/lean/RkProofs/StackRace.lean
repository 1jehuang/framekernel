import RkProofs.SplitWalk
import RkProofs.StackWalk
namespace StackAlias
open FormLang.X86 SplitWalk

theorem splitStack (edit : Edit) (pa root : Nat) (m ref : Mem)
    (pte : chain pa 3 root ref) (slots : agrees edit (high + pa) 3 root m ref) :
    ∃ l, (interleave edit (high + pa) 3 root true true false m).1 = some l ∧
      l.w = true ∧ l.u = false ∧ l.frame + (high + pa) % 4096 = pa := by
  rw [(consistent edit _ _ _ true true false m ref slots).1]
  exact translated pa root ref pte

-- Table slot coordinates, not byte displacements. The first read follows
-- slot 256 to an empty child. Detach it before repurposing the child.
private def initial : Mem := fun a => if a = 256 then 0x1003 else 0
private def reuse (m : Mem) := upd (upd m 256 0) 4096 0x183
private def race : Edit := fun n m => if n = 2 then reuse m else m
private def address := high + 24
private def probe (l : Option Leaf) := l.map fun e => (e.frame, e.w, e.u)

theorem detachedChild :
    probe (walk initial 0 address).1 = none ∧
    probe (walk (upd initial 256 0) 0 address).1 = none ∧
    probe (walk (reuse initial) 0 address).1 = none ∧
    probe (interleave race address 3 0 true true false initial).1 = some (0, true, false) := by
  decide

theorem detachedNotConsistent : ¬ agrees race address 3 0 initial (reuse initial) := by
  intro h
  have eq := congrArg probe (consistent race address 3 0 true true false initial (reuse initial) h).1
  rw [detachedChild.2.2.2] at eq
  change some (0, true, false) = probe (walk (reuse initial) 0 address).1 at eq
  rw [detachedChild.2.2.1] at eq
  contradiction
end StackAlias
