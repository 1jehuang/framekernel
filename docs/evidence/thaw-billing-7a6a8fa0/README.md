# CPU billing across thaw — local guest

`bash scripts/run-qemu-thaw-billing-revision.sh 7a6a8fa0` built the EFI and fixture from the same revision. The two-vCPU guest exited 33 and the runner succeeded. The six lines in `receipt.txt` are the guest measurements and verdict, not the complete serial log. Times are microseconds; the cumulative parent delta after reap includes the restored worker's usage and is not a second charge to add to it.

From the repository root, replay the measured values with `python3 scripts/check-thaw-billing.py docs/evidence/thaw-billing-7a6a8fa0/receipt.txt`. To check byte identity of the original artifacts, run `sha256sum -c /absolute/path/to/original.sha256` in the retained `thaw-billing.8VZaHG51` run directory. Rebuilding is a new observation; absolute times and hashes need not match. This run tested one runnable worker, not migration between physical hosts.
