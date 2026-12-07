# Linked usercopy evidence receipt

Verifier revision `f1eed46e69b039b149a85d14bcaab2108e5a9158`. This is the checker revision, not an assertion about which checkout built the ELF. The subject is the unstripped x86-64 ELF identified below, not every kernel configuration or the UEFI artifact. Supply that ELF and run from the repository root:

```sh
set -eu
elf=target/bios/x86_64-unknown-none/release/boot-bios
printf '%s  %s\n' 92562f2d3f1a35291a96dffc3437007b80f1c36d130a054d4175a0094fbf4bc1 "$elf" | sha256sum -c -
sha256sum -c <<'HASHES'
34a5c4529861b676a144dd5f57bc0c799da50e00fdd2caa3de921fd0bd178217  scripts/verify-usercopy-asm-lean.py
d34d9f64ce5daf0623e155b0b9af752f4a2a78ffe7fb9aa96c43da537ec26cf3  proofs/lean/RkProofs/UsercopyAsm.lean
HASHES
python3 scripts/verify-usercopy-asm-lean.py "$elf"
```

Passed with Lean 4.36.0 (`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`), GNU nm/objdump 2.47 and Python 3.14.10. `copyPrefix` reported only `propext`, `Classical.choice`, and `Quot.sound`.

* `hal::uaccess::instruction_copy::{from_user_site,to_user_site}`: under DF=0, disjoint non-wrapping spans, no physical aliases, and stable ordinary RAM, any completed prefix copies the original source bytes and preserves all other bytes. Includes zero and full length. The restricted decoder rejects 13 controls, one low-bit flip at each instruction-byte position across both sites.
* `hal::uaccess::instruction_copy::return_efault`: assuming control has already arrived and the original call stack is intact and readable, the restricted register/stack interpreter returns `-14` to the saved PC and preserves the stack suffix. Each of eight byte-position mutations violates the contract on a concrete witness.

Trusted: ELF symbol attribution, binutils disassembly bytes and the restricted instruction interpretation. Not certified here: reaching the right handler, concurrent remapping, SMAP windows, hardware fault semantics, or the stack premises. This receipt does not close the usercopy or repository-wide evidence gate.
