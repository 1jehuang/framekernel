# Emulated NVMe interrupt delivery on VT-d and AMD-Vi

Two four-vCPU QEMU/KVM boots used the EFI built from `f768e54a`, private copies of the same starting disk, and the q35 split interrupt controller. Both exited with guest success (QEMU status 33). The comparison is of **recorded** pre-boot SHA-256 values, not an attestation:

| Input | SHA-256 |
|---|---|
| EFI | `3c822161ce214e504394efeb0e8a69108ee017edd7a00ee9b13f5c4205e845c8` |
| Starting disk | `856c7bf021b2d60bc2a81a59ee9c2e1789086c13600af5d6599282f2bdf0884f` |

| Guest observation | Intel VT-d | AMD-Vi |
|---|---:|---:|
| IRQ commands / wakes / device IRQs / polls | 2 / 2 / 2 / 0 | 2 / 2 / 2 / 0 |
| Final DMA ledger (used / capacity) | 47 / 4096 | 48 / 4096 |

The separate VT-d run with interrupt remapping disabled still reported DMA translation, but warned that device interrupts were not isolated. Successful IRQ delivery with remapping enabled does not test rejection of an unauthorized interrupt, physical device quiescence or tenant isolation.

For retained evidence, compare each pair of `before.sha256` files with `scripts/check-iommu-input-digests.py`, then run `scripts/check-nvme-irq.py` and `scripts/check-dma-ledger.py` with Python on each enabled arm's `serial.log`. The local raw log digests are:

- `paired-ir.pcD2BLUR/on/serial.log`: `06c485088228c0d51e2bf13b002c36eaa1fd4be544f8ad24334e559059c84db7`
- `amd-ir-live.34hG3yYo/serial.log`: `f3e842077b9feb69395ef004ddfc1cffe5d0b80fc9be7a6ed2623f8fd8083e5f`
