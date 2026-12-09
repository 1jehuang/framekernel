# Two local QEMU/KVM worker latency replays

Each file retains the ordered `PEER-` lines from one two-vCPU boot, with CRLF normalized. The fixture and checker came from `8f98948`; this is not a kernel source attribution. Both boots used EFI SHA-256 `04d7f0c20bf28462615f800ebcf25b2ad791226683ea39159256d9b0bc6f0663` and worker SHA-256 `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`.

| Order | Original serial SHA-256 | Isolated p99 (ns) | Full-quota peer p99 (ns) |
|---|---|---:|---:|
| isolated-first | `9ba8c5cae3fc0d42c74fe96f41ceaf4b3ff0599f9cf7f5972cfab397c0fb41c0` | 247611 | 275525 |
| pressure-first | `09a2ab29a8d7220368afc030cab4bd01c7664a4be0c5fb9a08b9b2768fc4dda5` | 306643 | 268500 |

From the repository root:

```sh
for order in isolated-first pressure-first; do
  python3 scripts/report-worker-peer.py "docs/evidence/peer-replay-8f98948/$order.txt" 1000 "$order" --check-p99 || exit 1
done
```

Neither run supersedes the earlier failing comparison in `docs/evidence/worker-quota-peer-1000.txt` or establishes a production latency bound.
