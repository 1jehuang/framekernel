# rust-kernel

A multi-tenant, snapshot-native, Linux-ABI sandbox OS written in Rust using a **framekernel** architecture.

Designed for:
- **Jcode Serverless** execution environments (ephemeral workspaces, CoW snapshots, instant freeze/thaw)
- **Multi-tenant cloud compute / `justrust-cloud`** (elastic CPU/RAM bursting without VM ballooning, shared read-only page cache, memory-safe isolation)

## Architecture

- `crates/hal` — Hardware Abstraction Layer (`no_std`, isolated `unsafe` boundary for CPU, MMU, traps, serial, and VirtIO/hardware primitives)
- `crates/kernel` — Core OS (`no_std`, `#![forbid(unsafe_code)]`: scheduler, memory/VMA, CAS/CoW VFS, Linux x86_64 syscall ABI)
- `crates/boot-uefi` — Minimal x86_64 UEFI boot entry that hands off to `kernel::kmain`

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the full design and milestone roadmap.

## Quick Start (QEMU)

```sh
./scripts/run-qemu.sh
```
