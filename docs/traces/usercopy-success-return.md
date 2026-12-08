# Linked usercopy success-return evidence

The memory-prefix theorem did not establish what the caller receives after a
successful REP. For each directional site, both artifact checkers now apply
`UsercopyAsm.successReturn` to its actual symbol bytes. For every incoming RAX,
saved PC, and stack suffix, the modeled epilogue returns full-width RAX = 0 to
that PC and leaves that suffix intact. The MOV immediate is interpreted in
little-endian order rather than recognized as a magic zero. On ELF, flipping
one low bit at each of the 13 site-byte positions breaks the success contract
on a concrete input, including four still-decodable nonzero MOV immediates.

Reproduce from the repository root with the existing linked artifacts:

```sh
elf=target/bios/x86_64-unknown-none/release/boot-bios
d=target/x86_64-unknown-uefi/release
sha256sum "$elf" "$d/boot-uefi.efi" "$d/boot_uefi.pdb"
python3 scripts/verify-usercopy-asm-lean.py "$elf"
python3 scripts/verify-efi-usercopy.py "$d/boot-uefi.efi" "$d/boot_uefi.pdb"
```

Observed SHA-256, in command order:

```
92562f2d3f1a35291a96dffc3437007b80f1c36d130a054d4175a0094fbf4bc1
06df71717e5f3055d66e45e07e54cf5cac0a0efdb8bd50047a86fe386d1a9eee
16aaa1f63c315f912ad98a4cfcb960633443191c98de945cf4fba9db53adbf52
```

Both passed. This assumes REP completed and RET can read an intact CALL frame
and transfer to its saved PC. The restricted instruction semantics and symbol
attribution are trusted. This does not certify RFLAGS, trap dispatch, SMAP
state, stack integrity, all callers, or production hardware.
