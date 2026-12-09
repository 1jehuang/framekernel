# Two-vCPU live-worker freeze admission

Local QEMU/KVM, 8 GiB, no NIC, same worker (`d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`) and tree-internal stdio. After verifying RPC 1, the guest retries **only** `EBUSY`, at most eight attempts with 10 ms sleeps between them. The kernel itself waits at most one second for running descendants per freeze attempt. A retry followed by a snapshot ID is transient contention. Eight failures are a failed test, never permission to capture the running task.

| EFI | CPUs | Result |
| --- | ---: | --- |
| Previously passing one-CPU EFI from `2f0767e` | 2 | RPC 1, then eight consecutive `EBUSY` returns |
| Fresh `ebad33a` (includes AP lease lifetime fix) | 2 | Same persistent failure |
| Same revision plus the two sleep syscalls classified as waits | 2 | Four boots: first freeze succeeded, original reaped, restored RPC 2 verified |
| Same patched EFI | 1 | First freeze succeeded, original reaped, restored RPC 2 verified |

The failing workload repeatedly entered `clock_nanosleep`, `epoll_wait` and `read`. Counting a retried sleep as forward progress reset the scheduler's idle rotation counter. Treating timer waits like the existing I/O waits lets the scheduler park an idle worker normally. No admission, lease recall, timeout, or snapshot capture rule changed. These boots do not exercise a transient `EBUSY` followed by success and are not bare-metal evidence.

Reproduce: `LIVE_SMP=2 PEER_WORKER_BIN=/path/to/jcode scripts/run-qemu-live-worker-revision.sh HEAD`.
