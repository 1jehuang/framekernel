# NVMe timeout and reset: local media readback

Both runs used the fixture and kernel source at `2900e132de157b6e5a6af9d65ff15377ad4e62b8`. They used disposable QEMU disk images. Neither run tested physical hardware or abrupt power loss.

| Observation | Intel VT-d | AMD-Vi |
|---|---|---|
| After an admin or I/O command timeout, subsequent commands were refused; read destinations and queue tails remained unchanged | Pass | Pass |
| After confirmed reset, the probe frame lost its DMA grant and pin; fresh Identify returned the expected controller serial | Pass | Pass |
| The recovered I/O queue read all 512 seeded bytes at LBA 7 and wrote their bitwise complement | Pass | Pass |
| After guest exit, host readback matched the new LBA 7 contents, the unchanged neighbors at LBAs 6 and 8, and the original nonzero LBA 0 targeted by refused zero writes | Pass | Pass |
| When reset confirmation was withheld, the same probe frame remained pinned and granted, and both reinitialization attempts were refused | Pass | Pass |

To replay, use a clean checkout at the revision above and run `bash scripts/run-qemu-nvme-command-timeout.sh intel` and `bash scripts/run-qemu-nvme-command-timeout.sh amd`. Each script instruments a temporary source archive. The lost-reset path simulates a missing reset confirmation; its result is evidence of driver quarantine behavior, not proof that a real device stopped DMA.

The combined build and execution logs for this replay are in local evidence directory `nvme-pinned.5rl2qiY0`. Their SHA-256 digests identify these runs, not expected byte-identical output from future runs:

- `intel.log`: `5046f52b3b6b33a5c9f43977817dbf29dfb1d36ad0bb649a167395239801eba0`
- `amd.log`: `d089c6316c7eecbec0e66a7870130cdede26208e478158f25e4be393c4490caf`
