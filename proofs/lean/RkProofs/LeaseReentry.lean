import FormLang.Sys.TsoSpin

/- The outer execution obeys the spin protocol. A nested interrupt is NOT
assumed to follow Spin.Act (which would exclude reentry by construction).
Instead try a raw locked instruction on the same CPU, with arbitrary scratch
registers. Assumes the HAL guard is live, correct CPU/address selection and
x86 locked lowering. Not a proof of interrupt delivery or panic recovery. -/
namespace LeaseReentry
open FormLang.Isa FormLang.Sys.Tso FormLang.Sys.Tso.Spin

theorem nested {ps m s i} (run : Run (start ps m) s) (outer : s.pc i = .held)
    (r : Mem) (d a e n : Nat) (addr : r a = X) (expectFree : r e = 0) :
    exec1 (.cmpxchg d a e n) r (buf s.hw i) s.hw.mem =
      match buf s.hw i with
      | [] => some (upd r d 1, [], s.hw.mem)
      | _ :: _ => none := by
  have taken := (word_iff (trace_inv (init_inv ps m) run)).mpr ⟨i, Or.inl outer⟩
  cases buf s.hw i <;> simp [exec1, addr, expectFree, taken]

/-- Whenever the attempt retires, it returns busy and leaves memory intact.
No assumption of an empty local buffer or eventual instruction retirement. -/
theorem refused {ps m s i} (run : Run (start ps m) s) (outer : s.pc i = .held)
    {r r' : Mem} {d a e n : Nat} (addr : r a = X) (expectFree : r e = 0)
    {b k} (retired : exec1 (.cmpxchg d a e n) r (buf s.hw i) s.hw.mem = some (r',b,k)) :
    r' d ≠ r e ∧ k = s.hw.mem := by
  rw [nested run outer r d a e n addr expectFree] at retired
  split at retired <;> simp_all
  rw [← retired.1]
  simp [upd]
end LeaseReentry
