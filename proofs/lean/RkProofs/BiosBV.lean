import Std

/-! Arithmetic normal forms for constant bootstrap page masks. All transformations
below use ordinary Lean lemmas and `omega`, not native evaluation. -/
namespace BiosBV

theorem flags {x f k : Nat} (h : x % 2^k = 0) (hf : f < 2^k) : x ||| f = x + f := by
  have hx := Nat.mod_add_div x (2^k)
  rw [h, Nat.zero_add] at hx
  conv => lhs; lhs; rw [← hx]
  rw [← Nat.two_pow_add_eq_or_of_lt hf, hx]

theorem upper (x k n : Nat) : x &&& ((2^n-1)*2^k) = (x / 2^k % 2^n)*2^k := by
  rw [← Nat.mod_add_div (x &&& _) (2^k), Nat.and_mod_two_pow, Nat.and_div_two_pow]
  rw [Nat.mul_div_cancel _ (Nat.two_pow_pos _), Nat.and_two_pow_sub_one_eq_mod]
  simp [Nat.mul_comm]

macro "boot_nat" : tactic => `(tactic| (
  try simp only [← BitVec.toNat_inj, BitVec.lt_def, BitVec.le_def, BitVec.toNat_and,
    BitVec.toNat_or, BitVec.toNat_mul, BitVec.toNat_add, BitVec.toNat_shiftLeft,
    BitVec.toNat_ushiftRight, BitVec.toNat_setWidth, BitVec.toNat_append_eq_mul_add,
    BitVec.toNat_ofNat, BitVec.ofNat_eq_ofNat, BitVec.natCast_eq_ofNat,
    BitVec.toNat_ofNatLT, BitVec.toNat_not, Nat.shiftLeft_eq, Nat.shiftRight_eq_div_pow] at *
  try simp only [Nat.reducePow, Nat.reduceMod, Nat.reduceSub,
    Nat.reduceOr, Nat.reduceMul, Nat.reduceAdd] at *))

theorem low9 (x : Nat) : x &&& 511 = x % 512 := Nat.and_two_pow_sub_one_eq_mod x 9

theorem low12 (x : Nat) : x &&& 4095 = x % 4096 := Nat.and_two_pow_sub_one_eq_mod x 12

theorem low21 (x : Nat) : x &&& 2097151 = x % 2097152 := Nat.and_two_pow_sub_one_eq_mod x 21

theorem low30 (x : Nat) : x &&& 1073741823 = x % 1073741824 := Nat.and_two_pow_sub_one_eq_mod x 30

theorem upper32_12 (x : Nat) : x &&& 4294963200 = (x / 4096 % 1048576)*4096 := upper x 12 20

theorem upper64_21 (x : Nat) : x &&& 18446744073707454464 = (x / 2097152 % 8796093022208)*2097152 := upper x 21 43

theorem upper64_30 (x : Nat) : x &&& 18446744072635809792 = (x / 1073741824 % 17179869184)*1073741824 := upper x 30 34

theorem flag3 (x : Nat) (h : x % 4 = 0) : x ||| 3 = x + 3 := flags (k := 2) h (by decide)
theorem flag131 (x : Nat) (h : x % 256 = 0) : x ||| 131 = x + 131 := flags (k := 8) h (by decide)
theorem flag155 (x : Nat) (h : x % 256 = 0) : x ||| 155 = x + 155 := flags (k := 8) h (by decide)

/-- Normalize flag bits and masked fields to linear arithmetic, retaining every
fixed-width reduction as a modulus. For the constant masks used in BIOS paging. -/
macro "boot_bv" : tactic => `(tactic| (
  boot_nat
  try simp only [low9, low12, low21, low30, upper32_12, upper64_21, upper64_30] at *
  try simp (disch := omega) only [flag3, flag131, flag155] at *
  omega))
end BiosBV
