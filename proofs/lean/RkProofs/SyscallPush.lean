import Std

namespace SyscallPush
/-- The stack abstraction consists of 64-bit words with RSP at the head.
Assume a writable canonical downward stack with room for the whole frame.
The word list is the prior stack suffix, not a bound on register values. -/
structure Stack where
  sp : BitVec 64
  words : List (BitVec 64)
  deriving DecidableEq

def push (s : Stack) (v : BitVec 64) : Stack := ⟨s.sp - 8, v :: s.words⟩

/-- Decode only long-mode PUSH r64 and REX.B PUSH r64. RSP operands are
outside this block and rejected (including RSP's special push behavior). -/
def decode : List Nat → Option (List Nat)
  | [] => some []
  | 65 :: op :: rest => if 80 ≤ op ∧ op ≤ 87 then (decode rest).map ((op-80+8) :: ·) else none
  | op :: rest => if 80 ≤ op ∧ op ≤ 87 ∧ op ≠ 84 then (decode rest).map ((op-80) :: ·) else none

def contract (bytes fields : List Nat) : Prop :=
  ∀ (regs : Nat → BitVec 64) (s : Stack),
    (decode bytes).map (fun ops => ops.foldl (fun st r => push st (regs r)) s) =
      some ⟨s.sp - 120, fields.map regs ++ s.words⟩

end SyscallPush
