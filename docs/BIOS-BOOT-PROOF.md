# Legacy BIOS trampoline: linked-image Lean proof

**Boundary:** `_start32` in the final Multiboot2 ELF to the first instruction of `bios_main`. This is a conditional proof of our trampoline, not a proof that arbitrary firmware boots or that the kernel after the call is safe. The UEFI path is separate.

## What the certificate says

* The 32-bit entry clears IF and DF, saves the Multiboot magic and physical information pointer, and preserves them across CPUID using two stack words. The feature bit selects the supported bootstrap page size.
* With 1 GiB pages the assembly builds 32,768 leaves (32 TiB, not 64 TiB). Without them it builds 2,048 leaves of 2 MiB (4 GiB). The loops terminate, write the modeled entries, and set PCD and PWT on the 3 to 4 GiB MMIO range. The proof reconstructs the address from the high and low dword stores. Both alternatives identity-translate the whole low image, including the code, GDT, tables and stack. An identity translation does not imply RAM exists at the address or prove an effective hardware memory type.
* Under the processor assumptions below, the control-register and EFER writes enable IA-32e, the far jump selects the 64-bit code segment, and the relative `call` targets the linked `bios_main`. On entry, RDI and RSI contain the zero-extended input words, RSP equals the linked stack top minus eight (`RSP % 16 == 8`), and the return slot contains the actual address following `call`. The high halves of the incoming registers need not be zero.

## How the proof is connected to the binary

`scripts/bios-lean-image.py` extracts addresses, bytes, permissions and the zero-filled scratch extent from the **post-fixup ET_EXEC ELF that `build-bios-img.sh` copies into the disk image**. It uses ELF program headers, not a dump of the assembly source. It requires nonoverlapping identity-loaded segments, executable code and writable zero-initialized tables/stack. Lean checks relocation-sensitive byte equality for the 32-bit and 64-bit code and the GDT/GDTR. The encoding of each modeled instruction block is checked against those bytes.

The generated `linkedHandoff` specializes `BiosTrace.handoff` to the extracted ELF. `BiosPath` threads the program counter and registers through the selected loops to the control-register block. `BiosTables` relates the resulting physical dwords to the page-table walk and proves that writes in one allocated table preserve the others. `BiosGdt` decodes the linked descriptor bytes. The gate prints the ELF SHA-256, audits theorem axioms, and checks that nine corrupt instruction/descriptor variants and five invalid ELF layouts are rejected. The digest identifies a run; it is **not** a substitute for checking the next build.

## Reproduce

```sh
# Requires the pinned Lean toolchain (proofs/lean/lean-toolchain)
# and stable Rust with the x86_64-unknown-none and x86_64-unknown-linux-musl targets.
./scripts/verify-bios-lean.sh                                  # fresh release ELF
./scripts/verify-bios-lean.sh path/to/post-fixup/kernel.elf    # audit one artifact
QEMU_KVM=0 QEMU_CPU=qemu64,+rdrand,+pdpe1gb ./scripts/run-qemu-bios.sh
QEMU_KVM=0 QEMU_CPU=qemu64,+rdrand,-pdpe1gb ./scripts/run-qemu-bios.sh
# Separate runtime checks after the verified trampoline:
RELEASE=1 ./scripts/run-qemu-iommu.sh --bios
RELEASE=1 ./scripts/run-qemu-amd-iommu.sh --bios
# One tracked-source build and one disk across all three device configurations:
./scripts/verify-bios-dma-revision.sh HEAD
```

The revision gate compares the disk's `kernel.elf` with the build output,
checks the linked Lean proof, and boots the same disk with VT-d, AMD-Vi,
then neither. Each boot uses a fresh NVMe scratch image. A deliberately
wrong disk digest must fail before launch. With no remapper the gate
requires an explicit refusal, not just a nonzero exit; a panic is accepted
only when attributed to that refusal. The archive, hashes, proof log and
serial logs remain under the printed `target/bios-dma.*` directory.

The plain BIOS runner opts out of mandatory DMA translation for development.
The two `--bios` gates require translation, a single high-half Multiboot2
receipt, domain attachment, a blocked NVMe access to an unmapped frame,
and a bounded teardown ledger. They exercise emulated remapping after
`bios_main`, not physical device drain or interrupt isolation on Nitro.

**Recorded local run (2026-12-06 UTC):** The release disk from source `d9186ba` contained `kernel.elf` with SHA-256 `4e7920ca0b2520cd28dd403c40370a9e4bd06bcc5645b729d94f046059d54fc0` (extracted from FAT and compared with the build output). SeaBIOS/QEMU TCG with `qemu64,+pdpe1gb` and `qemu64,-pdpe1gb` both reached the kernel self-test pass marker and exited 33. This was not a new AWS run.

**Translated local runs (2026-12-13 UTC):** Both release runs blocked NVMe
DMA to an unmapped frame. The VT-d teardown ledger was 45/4096 and AMD-Vi
was 46/4096. The two builds were not byte-identical. Each disk's FAT
`kernel.elf` matched its own post-fixup ELF byte-for-byte, and each passed
the linked Lean certificate and corrupt-image controls separately:

* VT-d SHA-256 `7c88e191b367b2e0b5eeefa018266d298b734fd9039c1cd8ff47f3e26d037d5c`
* AMD-Vi SHA-256 `dd34f4e70619c3d96fe7acb904f919b2bea66b9b187a7b89afb8f9bc7c412e03`

**Single-disk replay (2026-12-13 UTC):** `scripts/verify-bios-dma-revision.sh 4231d629`
checked the same BIOS disk before and after all three boots. Its embedded ELF
had SHA-256 `1583f7f8995a8269e30b3ed5582829f77c5d31ff3f01ed9361e0d38c89760c94`.
VT-d matched the requester, page and direction. AMD-Vi matched the requester
and I/O page fault code only. Without either remapper, the kernel refused
bus mastering at e1000 initialization. Separate UEFI boots of this revision
passed both translation checks; they did not use the BIOS disk.

## What remains trusted

The restricted x86 instruction semantics and their encodings are reviewed models, not a verified implementation of the complete x86 decoder. The ELF reader, GRUB loading the correct bytes and clearing BSS, and the processor/MMU behaving according to the modeled rules are trusted. Entry requires flat protected-mode CPL0 segments, appropriate control state, A20, supported features and address width, usable writable/nonaliasing scratch and stack, and no interfering interrupts, DMA or other writers. Code, descriptor and stack accesses must be physically supported. Hardware descriptor side effects, caches, faults, arbitrary asynchronous events and the body/validity of the Multiboot information structure are outside the theorem. QEMU boots exercise this boundary; they do not certify AWS hardware or the rest of the boot chain.
