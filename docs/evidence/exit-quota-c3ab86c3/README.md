# Workspace quota across child exit

Single-vCPU QEMU/KVM, runner `c3ab86c3`, EFI previously built from `be75bcaa`. The runner rebuilt the guest fixture. QEMU exited 33; the runner exited 0. The child consumed seven logical blocks in its private thawed workspace. The parent's count did not change while the child held the file or on reap; unlinking the parent's own file restored two blocks. This is not evidence of a physical memory refund.

From the repository root, replay the extracted result with `python3 scripts/check-exit-quota.py docs/evidence/exit-quota-c3ab86c3/receipt.txt`. To check the complete original artifacts, run `sha256sum -c /absolute/path/to/run.sha256` from the retained run directory and pass `serial.log` to the checker. Only the extracted result and hashes are versioned here. For a new boot, use `scripts/run-qemu-exit-workspace-quota.sh`; rebuilt inputs need not have identical hashes.
