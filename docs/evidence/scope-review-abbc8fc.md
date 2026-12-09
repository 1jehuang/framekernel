# Scope review worksheet: abbc8fc (unsigned)

**Disposition: not approved for mutually untrusted tenants.** This worksheet pins a source revision for review; it does not select a production image or authorize measurement or deployment.

**Do not promote this image.** When QEMU TCG exposed SMAP, the pinned EFI still reported `smap=unsupported`. Its static usercopy checks below are not runtime evidence of SMAP enforcement. Commit `c9d4aa0` corrects CPU feature detection; keep this worksheet as historical evidence rather than substituting a new digest in place.

The separate corrected test EFI had SHA-256 `4ea193e91557977fb14bdbb707d1ff6b4212800f7defff7b6922dccd64d1bfc0`. With SMEP exposed in both boots, SMAP enabled produced the stray-read fault receipt; SMAP hidden produced the unsupported receipt. Both guests passed the usercopy fault checks and exited 33. Local logs in `smap-fix.5aGn7twF`: `on.log` SHA-256 `01bc78256f9421664ba7f3d547025cb1a1d9e111c49dab357ac5718b8295f6ee`; `off.log` SHA-256 `0411bb34fd9ef1fcd37df6638574547ce6e925a52d1ac43ab2373187ee70c73d`. Neither boot transfers the older image's other results or supplies release approval.

| Input | Value |
|---|---|
| Source commit | `abbc8fc9cb961773b9bfb4ef65490411a00e7202` (Git tree, not the working directory) |
| Contract | `docs/SERVERLESS-RELEASE-CONTRACT.md` at `2ad40c5f78eb53c0e839468a3ad63ff4cb6b123a`; blob `41f0b5f28ed8063d005d57fb9d6d7ac0c6cca0d3` |
| Local review EFI SHA-256 | `2b0cd68108ac996bec560116906d57b63317bb39f4d2a5726259df01f7585da2` (after KPTI stamping; not selected for deployment) |
| Physical host, device and firmware inventory | Not provided |
| Intended admission stage | Not selected by release owner |

| Assumption or exclusion | Evidence available and remaining exposure | Release owner | Independent security reviewer |
|---|---|---|---|
| CPU, IOMMU and device completion semantics | Both QEMU boots below used the pinned EFI and delivered remapped NVMe interrupts. Neither establishes physical device completion or reset behavior. | Pending | Pending |
| Compiler and linked artifact implement verified semantics | The local review EFI passed soft-float and KPTI image checks (29 entry stubs, 8 reviewed data statics). These checks do not prove general compiler correctness or bind all source proofs to this image. | Pending | Pending |
| Trusted firmware, host operator and control plane; physical attacks excluded | No candidate-specific inventory or signed acceptance of this trust assumption is attached. | Pending | Pending |
| Residual timing/cache channels and tenant placement restrictions | No approved placement restriction or acceptance of residual exposure is attached. | Pending | Pending |

Before signing, pin the missing inputs. For each row both people must record their name, date, decision, restrictions and approval reference. Preserve disagreements. Changing the source, image, hardware configuration or admission stage requires reviewing the record against the new inputs; do not carry approvals forward implicitly.

Local build record: clean Git archive of the source above, `scripts/build-usertests.sh`, release `boot-uefi` for `x86_64-unknown-uefi`, `RK_REQUIRE_IOMMU=1`, `RUSTFLAGS=-C target-cpu=x86-64-v3`, no optional Cargo features requested. Offline dependency resolution produced a Cargo.lock with SHA-256 `b348972dc7f6b6be892f61ddce6bf431430d453c3444f1819cfc743287401b3e`. Rust compiler: `58cf8f9c35b355199727627d07ae34a4e2846d67`. Local evidence directory: `scope-efi.b9nhEfyB`. The EFI was hashed after `check-kpti-image.py --selftest --stamp`; this was one build, not a reproducible-build comparison or hardware run.

### Exact-image guest receipts

QEMU 11.1.4, KVM, q35 with split irqchip, two vCPUs, 256 MiB RAM. OVMF code SHA-256: `cbabb20bb33d960f9106e0d76cd0668000ffc5bbcc2de3717eb4db7806532801`. The EFI hash matched before each boot and after the last. Both guests exited 33, reported six NVMe device interrupts with zero polls, and reported `ena=absent`.

| Local serial | Bytes | SHA-256 | Post-teardown ledger |
|---|---:|---|---:|
| `intel.serial` | 13551 | `e3b74c8d29b7dcb7cba3bf972867037a106ec75be71a94a59d0d2ffeec1a4706` | 47/4096 |
| `amd.serial` | 46314 | `f79bc4b58f95aeca4bc89c3cbe1480546b823dad3a01af16310a15f640fe01d9` | 48/4096 |

The full logs are local, not embedded in this record. From the repository root, set `receipts` to the saved directory `scope-efi-boots.ustjnhPv`; compare `sha256sum "$receipts"/{intel,amd}.serial` against the table, then run both `python3 scripts/check-nvme-irq.py "$log"` and `python3 scripts/check-dma-ledger.py "$log"` for each log. Missing logs mean the receipt is unavailable, not verified.

**No-remapper control.** With the same EFI and NVMe present but no IOMMU, the guest exited 35. The no-IOMMU validator required the specific missing-DMAR/IVRS panic and rejected successful device attachment or untranslated-DMA markers. This was a successful refusal, not a successful workload boot. Local serial: `scope-noiommu.RGEExZhS/target/qemu-iommu-required-serial.log`, SHA-256 `06adeb6704c31829bf0b314d404de7df45fd03b3a2c7f5d7a5227b9eede4bf06`.

### Linked instruction checks

Use the EFI above and its matching `boot_uefi.pdb` (SHA-256 `42e9adb6f5162d27a62fe48fe356ddf0431f1526c72dd03a55c462c0d06c4f0c`) with the scripts at `abbc8fc`:

| Command (EFI and PDB paths follow the options) | Observed result | Local log SHA-256 |
|---|---|---|
| `python3 scripts/verify-entry-asm.py --with-usercopy` | 39 contracts, 665 paths, no failures. Both copy sites, the EFAULT continuation and nine direct call windows checked. | `05f35448b36d8d61dacbdf90cdeecb2ae58241d3dac186497a5ea651d5dba251` |
| `python3 scripts/check-entry-semantics.py --selftest` | 6,514 differential runs, 800 branch cases, no mismatches; all 11 altered models detected. | `c50140b3f1dd6e23380f2326fd229f1bab6471a252592fb7d5e149b4eff97125` |

The differential checker declined the three trap-frame `test BYTE PTR [rsp+offset],0x3` forms (offsets `0x8`, `0x10`, `0x28`); its mismatch count does not cover them. Logs are `linked-entry-usercopy.log` and `linked-entry-semantics.log` in the local build directory above. These results do not certify the compiler or constitute either reviewer's decision.

### Follow-up: secondary CPU startup (local tests only)

The `c9d4aa0` boots above did not establish that secondary CPUs enabled the protections. `c211087334f68c7674716ac423b475da80da7420` moves initialization before secondary CPU startup. In a separate instrumented build, omitting that initialization made the secondary CPU report neither SMEP nor SMAP enabled when both were expected; the guest stopped with exit 35.

The uninstrumented `c211087` EFI has SHA-256 `b275172f0ecfeba1dffd4ecaf7be2f19c8c39f13a2bdd3cc8eaf9fad26e90fba`. Three four-vCPU boots used that image:

| Configuration | Observation | Serial SHA-256 |
|---|---|---|
| TCG, SMEP and SMAP exposed | Stray user read faulted; all three secondary CPUs executed Ring 3 probes. This boot did not measure each CPU's CR4. | `267a0ce42589071b89852b4a79dd8f3db5c85821db88d6bc4de02894db6b5262` |
| KVM, PCID on, INVPCID hidden | Eight recycled PCIDs observed their new owner's frame. | `d97fe9033f89742ad4326cb5967d1c397e97b31265a6bf98dd76269bed4a53b1` |
| KVM, PCID on, INVPCID exposed | Same eight successful observations; not an instruction trace. | `945a9f9bc8fec764a3ea5fd439f06f6b00a611224817aacab78da8c5da09f16a` |

These are engineering results for a different image, not replacement signatures or physical-host qualification. The disposition at the top is unchanged.

To replay the archived EFI and both interrupt-remapping receipts together, run `bash scripts/check-abbc8fc-receipts.sh "$receipts"`. It checks all three digests before running the IRQ and ledger validators. Passing authenticates no signer and does not change the disposition.

### Follow-up: SMAP exposed without SMEP

The `c9d4aa0` correction did not address this configuration. `08418f6` removes the dependency on SMEP when enabling SMAP. See [the four-configuration AP records](ap-access-08418f6/README.md) for the instrumented register checks. A separate, uninstrumented two-vCPU QEMU test used EFI SHA-256 `ac95e17ac896c1f44d1a79daa68fa701d5f608bc1561ab44e20e17fca96e5a5e` for all three boots:

| Features exposed | Usercopy result | Full serial SHA-256 |
|---|---|---|
| SMEP and SMAP | Stray supervisor read faulted | `c1861f6313f7afa230db4b3da8e582e29214de7ef3d8d7c30688f3c6cfffd97c` |
| SMEP only | SMAP reported unsupported | `7d608c8ee972ce854cec03c1f92230b03f24362c14897705821deb9361b3dc78` |
| SMAP only | Stray supervisor read faulted | `e4eb8d8b2f6255571202542d0c1d6516893f0965daff73849461da5d9b26dbda` |

All three passed the protected, absent, and partial-copy fault checks. The runner is `scripts/run-qemu-smap.sh` at `994399f`. This does not qualify physical hosts lacking SMEP, select a new release candidate, or change the original image’s **do not promote** disposition.
