# Portable snapshot authority: integration contract (not implemented)

The current `snapshot_ioctl` checks the control FD and extracts PID and parent PID. Export resolves snapshot ownership by PID; import passes only the sealed bytes to `tasks::import_snapshot`. Neither call supplies a tenant principal to `image_io::seal_key`. The boot key and a valid HMAC establish image authenticity, not authorization to restore the image into a particular worker.

Required before enabling mutually untrusted workers:

1. The trusted launcher assigns a stable tenant principal to the execution context before its first userspace instruction. Kernel fork inherits it; exec, namespace changes and image decoding cannot set it. Define trusted provisioning for the same principal on a destination host. Do not treat a reusable local charge domain or PID as that identity.
2. Snapshot capture records that principal as kernel metadata. Export requires the caller's principal to match in addition to existing snapshot-handle ownership. Import takes its expected principal from the current context, never from the image. Thaw preserves the destination's authority ceiling.
3. Reject an unassigned caller before image allocation, user-buffer copying or key derivation. Keep any single-tenant bootstrap compatibility explicit and separate from the multi-tenant release profile.
4. Acceptance uses two launcher-assigned principals sharing a host key. Verify each can round-trip its own image, neither can restore the other's authentic image, and denial publishes no snapshot and leaves object and frame charges unchanged. Repeat after PID and charge-domain reuse. On another boot, the same authorized principal succeeds with the configured key; a different principal or wrong key does not.

This is a design and acceptance contract. The prebuilt worker replay and tests of `snapshot_seal::open` do not satisfy it.
