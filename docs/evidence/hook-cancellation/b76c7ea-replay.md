# Worker cancellation after the sibling wake fix

Kernel source: `b76c7eac3dd19d787b259582f68c77a4cf00dfe2`. Local QEMU; prebuilt worker SHA-256: `d475e60ec9edd93d2e25c8fb8e806234208f5fe1eb096d5ab9054ad6fed8b797`.

Replay from a clean source tree with the matching worker binary:

```sh
JCODE_SMOKE_DESCENDANTS=1 JCODE_PREBUILT=/absolute/path/to/jcode bash scripts/run-qemu-rustc.sh
```

Runner exit: 0. Complete serial SHA-256: `d6998663dc73559645466cff92da608826d127457da61f7ad3e689fbf6da6432`. Selected guest lines in their original order:

```text
jcode exec-worker: cancelled hook descendant disappeared
jcode exec-worker: in-flight hook cancelled and reaped, follow-up ID matched
jcode exec-worker: overlapping peer hook completed after target group was reaped
jcode exec-worker: overlapping peer hook completed after timed-out group was reaped
```

This records one successful cancellation and timeout scenario with a surviving peer. It is not a latency distribution, a resource-leak census, or physical-host evidence.
