# ENA bring-up on c8a.metal-24xl (AMD): open issue

Status: **ENA fails** with `CREATE_SQ` returning status 6 (`ENA_ADMIN_UNKNOWN_ERROR`, ext 0).
It fails for both TX and RX host-placement SQs. The same driver passes on c7i.metal (Intel).
Everything else on c8a boots: AMD-Vi, NVMe, SPCR console, 96/96 CPUs, M3i rustc. The c7i console
logs predate the admin trace, so no c7i trace exists to diff against.

## Fixed along the way
- 76e3e55: AMD sysret SS RPL (STAR base `KERNEL_DS|3`). Fixed the #GP(0x18).
- 9f8432d: the 8259 spurious IRQ7 hit vector 15 and caused #GP(0x7b). The PICs are now remapped to
  0x30-0x3F, masked, and LINT0 is masked.
- The IOMMU fault on `05:00.0` is the deliberate NVMe blocked-DMA self-test, not ENA.
  The ENA device (46:00.0) has never faulted.

## Admin trace, smoke #8 (8f9abd4), cmd bytes 4..24, resp bytes 8..24
```
GET  dev_attr      ok  impl=1 ver=0x0a feats=0xd4205986 (no LLQ bit 4) caps=0x1f
GET  aenq          ok  supported=0xff enabled=0xff
SET  aenq 0xff     ok
SET  host_attr     ok  (os Linux, kernel 6.1.0, num_cpus=96, drv feats 0x5c, spec 2.0)
GET  max_q_ext v1  ok  16 tx/rx sq/cq, depth tx 0x400, rx 0x2000 (was 0x800 with drv feats 0)
GET  offload(11)   ok  tx=0x3 rx=0x7
GET  rss_ind(12)   ok  min=7 max=7
SET  mtu 1500      ok
CREATE_CQ TX irq vec1 8B depth256 -> ok  cq_idx=1 depth=256 numa_off=0 head_db=0 unmask=0x1008
CREATE_SQ TX host desc contig cq1 depth256 -> status 6
CREATE_CQ RX irq vec1 16B depth256 -> ok  cq_idx=0 depth=256 numa_off=0 head_db=0 unmask=0x1008
CREATE_SQ RX host desc contig cq0 depth256 -> status 6
```
MSI-X vectors 0/1 are unmasked and target the BSP at `DEVICE_IRQ_VECTOR` (0xF3, EOI only).
`ENA_REGS_INTR_MASK` is 0.

## Ruled out (each changed, still status 6)
Polled vs interrupt CQ; masked vs live MSI-X; ring depth 64 vs 256; host_info fields;
the HW_HINTS, offload and RSS GETs; TX vs RX direction; IOMMU (zero faults).

## Anomalies for the next round
1. (Corrected decode.) Both CQs report `cq_head_db_register_offset` 0 and the **same**
   `cq_interrupt_unmask_register_offset` 0x1008. Their cq_idx are 1 then 0.
2. `max_rx_sq_depth` changed with `driver_supported_features`. The device acts on host_info.
3. LLQ is not advertised, so Linux would also use host placement. A Linux AL2023 boot on c8a with
   `ena` debug (`dyndbg`) or the DPDK/FreeBSD admin trace is the cheapest ground truth.
   Capture its CREATE_CQ/CREATE_SQ fields and diff them byte for byte.

## Next steps (not yet run)
- Boot AL2023 on c8a.metal-24xl and capture the real ena admin sequence. Check `ethtool -l`, the
  dyndbg output for `ena_com_create_io_sq`, and any extra admin commands (e.g. SET_FEATURE 20/21/30/31
  from supported bits 21, 30, 31).
- Feature ids (current DPDK `ena_admin_defs.h`): 31 = HW_TIMESTAMP (optional). 21 and 30 are not
  in the public Linux or DPDK headers. Status 6 = `ENA_ADMIN_UNKNOWN_ERROR`, and no public source
  documents a cause. Device caps 0x1f include bit 3 EXTENDED_RESET_REASONS and bit 4 CDESC_MBZ.
  None of these is a mandatory SET_FEATURE.

## Linux reference capture (c8a.large, AL2023 6.18, ena 2.17.4g)

`scripts/aws-ena-linux-trace.sh` (bpftrace on `ena_com_execute_admin_command`, PCI
unbind/bind). Decoded trace: `docs/traces/ena-linux-c8a.large-al2023.txt`. Cost ~$0.10.

Findings vs our trace:
1. Linux's GET DEVICE_ATTRIBUTES returns supported_features **0xf4305df6**. Ours gets 0xd4205986.
   The extra bits (4 LLQ, 5, 6, 10, 20, 29) appear after Linux's SET HOST_ATTR, so the device
   gates them on host_info `driver_supported_features`. Our 0x5c hides LLQ.
2. Linux creates **TX SQs with placement DEV (LLQ)**: `sq_caps_2=0x03`. RX SQs use HOST (0x01),
   matching our encoding byte for byte (`40 00 01 01`, cq_idx, depth, ring address).
3. Before CREATE_*, Linux sends: SET AENQ 0xdf, SET LLQ (feat 4, v1), GET HW_TIMESTAMP(31),
   GET 20, GET RSS ind table(12), GET/SET RSS hash (10), SET HOST_ATTR again (with debug area),
   and SET MTU 9001 (14).
4. Linux CREATE_CQ: `cq_caps_1=0x20` (interrupt mode), entry words 2 (TX) / 4 (RX), depth 1024,
   msix 1..N. Responses match ours (head_db 0, unmask 0x1008/0x1028).

Hypothesis (untested): c8a's device needs the LLQ negotiation (host feature bit + SET LLQ) and
rejects SQ creation, including RX, until it happens. Next: copy Linux's
driver_supported_features exactly, then GET/SET LLQ, then TX in DEV placement.
