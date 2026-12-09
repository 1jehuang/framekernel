# Snapshot first return: local QEMU receipt

The December 8, 2026 local `01-reseed` run executed `/bin/first-return
--snapshot-first-return` in `/workspace`. Its runner reported QEMU debug-exit
status 33. The surviving `first-return.a7wZJ6/isolated.log` records guest
status 0, followed by the clean QEMU exit marker:

```text
snapshot first return: parent and both clones have distinct first draws
[rust-kernel] scripted acceptance 01-reseed passed
[rust-kernel] M1+M2+M3a-i self-tests passed; exiting QEMU cleanly
```

The staged ELF matched a fresh byte-for-byte rebuild of `crates/usertest/syscall_accept.c`
from `c0daf87c89987f0400413198a46557ffbda203f0` (compile the file named
`syscall_accept.c` with `gcc -O2 -Wall -Werror -fPIE -pie`). SHA-256:

| Artifact | Digest |
| --- | --- |
| Staged `/bin/first-return` and committed-source rebuild | `81a06172fe6a386a513390a728b97158b46362a46bd54fd0e1007de47e78bcd3` |
| Staged `esp/EFI/BOOT/BOOTX64.EFI` | `d0fc20ffcd5b13577a05cd844bf84de113100f7e99e83fe025a817b2f8401beb` |
| Original isolated serial log (unmodified bytes) | `784d419701dd46c6b1a945e73d9b7234384ea705231514f11f1e7b8068e5131b` |

This is one freeze and two sequential thaws of the same snapshot. Each process's
first syscall after the freeze return was a 16-byte `getrandom`, and all three
draws differed pairwise. This observation does not prove entropy quality or
reseed ordering under all schedules. The verified Git revision identifies the
guest fixture, not a clean build revision for the EFI image. No hardware or
cloud result is claimed.
