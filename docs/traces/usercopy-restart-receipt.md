# Linked usercopy restart equivalence

At `1735c01`, run `python3 scripts/verify-usercopy-asm-lean.py target/bios/x86_64-unknown-none/release/boot-bios`. Passed on ELF SHA-256 `92562f2d3f1a35291a96dffc3437007b80f1c36d130a054d4175a0094fbf4bc1`.

Both extracted directional sites decode to the operation checked by `UsercopyAsm.restart`. For arbitrary completed and remaining counts, the resumed suffix yields the same entire memory function as one uninterrupted run, including zero-length segments and overlapping offsets. The induction concerns the restricted DF=0 ordinary-memory instruction model. It assumes correct restart registers, non-wrapping addresses and no intervening memory changes. It does not prove fault delivery, register restoration, mapping stability, or that an EFAULT continuation retries. No boot, new artifact build, or hardware launch was required.
