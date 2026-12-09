# Shared-output linker differential, 2026-12-09 UTC

**Finding:** The clean worker failure in `source-worker-5084e3d.md` is not a general inability to link shared ELF files. The ordinary worker fills the global shared-frame reference table. A writable file mapping succeeds, but the first store cannot register its backing frame. No worker success or production fix is claimed.

## Successful controls

On Framekernel `5084e3d5d77198cab70766ad39453e2be4a914e5`, an additive `acceptance.d` control compiled `int answer(void){return 42;}` once with host `gcc -fPIC -c`. Native `/usr/bin/ld.lld` and guest `/bin/lld-wrap` linked that same object with `-shared --no-mmap-output-file --defsym=pad=0 --section-start=.text=0x1000`. Both used one linker thread. The guest `.check` compared the complete produced ELF against the native file, not just exit status: SHA-256 `39bbc6251fc909edf1afea655bca117e907eb811bb614b4aff443f5beec1e29d`. The compiler acceptance harness passed unchanged gates; serial SHA-256 `15cf8005330f5f13a4b40983331a64054a7f5521cdd135452af6ee5e04197ae0`.

On native Linux, Bubblewrap mounted that original source-workload rootfs's `/bin`, `/usr`, `/lib64` and `/workspace/j` read-only, provided `/dev`, `/proc`, an empty `/tmp` and a fresh writable `/workspace/j-target`. With `LD_LIBRARY_PATH=/usr/lib`, `HOME=/tmp`, `CARGO_HOME=/tmp/cargo`, and no `RUSTC_WRAPPER`, `/bin/cargo build --offline --locked --jobs 1 --package zerofrom-derive` in `/workspace/j/source` completed in 4.18s. This used the same staged tools and pinned sources as the failed guest, not a host substitute linker. The resulting `libzerofrom_derive-f311b458970cf070.so` SHA-256 was `978effe1421173b60bb08459e19a1be0d9d108bcf1c99424204bb2b429dc75c0`. This is a dependency control, not a native full-worker receipt.

## First failed mapping in the unmodified worker workload

In a scratch archive of the same Framekernel revision, logging only linker VM syscall returns reproduced the original SIGSEGV. A second diagnostic build also logged unsuccessful shared-frame registrations. Neither changed the mapping policy, table capacity, worker configuration or source pins. The serial sequence immediately before the first fault was:

```text
[ld-vm] 4647 9 0x0 0x3e3878 0x3 0x4001 0x8022387000
[shm-admission] refused addr=0x1e75b6000 live=98304
[rust-kernel] user #PF err=0x6 rip=0x80102a91f8 addr=0x8022387000: signo=11 si_code=0x1
```

The syscall was a successful read/write `MAP_SHARED|MAP_NORESERVE` file mapping. No intervening unmap or protection change occurred. LLD's ELF-header write faulted at the mapping's first byte. `shared_refs::RefTable::register` refuses at `N - N/4`, exactly 98,304 for `N = 1 << 17`. Both `PhysFrame::into_shared` and `into_shm` use this table. Read-only file pages can fall back to private copies; the file-backed shared write needs a real shared owner. `ShmObject::fault` releases the newly allocated frame on registration refusal and returns `ShmErr::Full`, which the fault handler reports as `Fault::Failed`. Merely raising the bound would move the cliff. A production remedy must admit mandatory shared owners under cache pressure without breaking mapping coherence, refcount lifetime, quota or snapshot rules.

VM-only serial SHA-256: `6cb365a3d1b56d284d538e3c560c18ee4d332f415cf72fecd021c4d1b79550ad`. Admission diagnostic serial SHA-256: `8c833b0f8159abbbc0ef26517768400934b370447b0bf9300a14b185d8d4ec51`. Both diagnostics exited 35. All runs were local, with no changes to the shared kernel checkout.
