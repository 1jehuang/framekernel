# syzkaller + Linux differential testing

Everything here runs on the cloud runner (`scripts/cloud-qemu.sh`), never the
laptop.

| file | role |
|---|---|
| `enabled.txt` | syscalls syzkaller may generate: `syscall_policy::SUPPORTED` minus `kill`/`tkill`/`tgkill`/`rt_sigqueueinfo`/`pivot_root` (they could signal or escape the driver). Regenerate with `scripts/syz-enabled.sh`. Each name expands to its syzkaller `name$*` variants. |
| `repro/*.c` | reduced reproducers for crashes and mismatches found so far. Each is a regression test: `diff-linux.sh` compiles and runs every one on both kernels. |
| `../../scripts/syz-gen.sh` | builds pinned syzkaller `syz-mutate` + `syz-prog2c` (cached in `/srv/rk/cache/syz`), generates N programs, converts with `-trace` (`### call=N errno=E`), compiles static. |
| `../../crates/usertest/syz_driver.c` | runs each program in its own session and scratch dir with a timeout, prints `SYZ BEGIN/END`, `SYZFS` (fs state). PID 1 of the Linux reference guest too. |
| `../../scripts/run-qemu-syz.sh` | bounded campaign on rust-kernel: batches, one boot per batch, crash = panic on serial or missing `SYZ DONE`; saves the program, C and log; per-syscall coverage. |
| `../../scripts/diff-linux.sh` | same suite (LTP subset, syscall_accept, repros, generated programs) on rust-kernel and on a distro Linux kernel; `syz-diff.py` prints the mismatch table. |

Mode: blind. syz-executor's coverage path needs KCOV (`/sys/kernel/debug/kcov`)
which rust-kernel does not implement, so programs are generated, not
coverage-guided, and coverage is reported per syscall (reached / succeeded).
