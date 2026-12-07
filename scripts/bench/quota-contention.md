# Object quota admission contention (host only)

From the repository root on Linux:

```sh
rustc --edition=2024 -O scripts/bench/quota-contention.rs -o /tmp/quota-contention
taskset -c 0-3 /tmp/quota-contention
```

At production revision `052d523`, Intel Core Ultra X9 388H (Dell XPS 14), Linux
7.3.6-arch1-2 x86_64, rustc 1.99.1 (58cf8f9c3), LLVM 23.1.1. Process affinity
CPUs 0-3, not isolated or frequency-locked. Wall-clock nanoseconds divided by
**total completed charge/drop pairs**, not individual worker latency. Each worker
performs 250,000 successful unit admissions immediately refunded via `KObj::drop`.
Each cell is min / median / max across seven runs after one discarded warmup,
alternating case order. Timing includes release of the start gate but not thread
creation or join. Independent ledgers are cache-line separated.

| Workers | Same ledger (ns/pair) | Independent ledgers (ns/pair) |
| ---: | ---: | ---: |
| 1 | 26.60 / 40.61 / 54.74 | 28.57 / 47.96 / 57.77 |
| 2 | 115.67 / 129.12 / 136.90 | 9.21 / 9.29 / 9.48 |
| 4 | 292.81 / 299.00 / 304.79 | 4.65 / 4.94 / 5.02 |

One worker accesses the exact same ledger in either case; the spread warns
against interpreting that row as a treatment effect. Two and four workers show
substantial same-ledger contention. This measures both lock and shared usage
counter traffic, not the incremental cost of the correctness fix. No concurrent
limit writers, syscall paths, HAL cost instrumentation, active shootdowns, or
Nitro hardware were measured. The host hooks for counters and shootdowns are
no-ops; the admission, spinlock, usage atomics, and token drop are production code.
