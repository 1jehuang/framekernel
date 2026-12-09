# Live snapshot CPU billing

`FREEZE` makes a reusable checkpoint, not a second runnable task. The caller
continues. `THAW` enqueues a fresh PID, not a copy of the source PID's run-queue
charges. Both processes contribute to the same session's `/sys/fs/cgroup/cpu.stat`.
That ledger keeps earlier work, including after a child is reaped. It does not
start at zero on thaw or charge the parent twice for its pre-freeze work.
This is a live, same-guest test, not a claim about cross-host import.

Run `scripts/run-qemu-thaw-billing-revision.sh HEAD` (or supply a commit) to build
the matching `xboot-principal` EFI and fixture from tracked files. To use a
prebuilt EFI instead, explicitly set `BILLING_EFI` for `scripts/run-qemu-thaw-billing.sh`.
The only measured worker spins in Ring 3 for 150 ms before freeze,
then the parent blocks for a second before thaw. The restored worker independently
brackets another 150 ms of computation with `CLOCK_BOOTTIME` while the parent
waits. A constant ledger, a reset at thaw, replayed CPU, billed suspension, or
lost child charges after reap fail different checks. Serial output reports
individual measurements; `inputs.sha256` records the image and firmware.
