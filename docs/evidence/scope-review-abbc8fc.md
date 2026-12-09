# Scope review worksheet: abbc8fc (unsigned)

**Disposition: not approved for mutually untrusted tenants.** This worksheet pins a source revision for review; it does not select a production image or authorize measurement or deployment.

| Input | Value |
|---|---|
| Source commit | `abbc8fc9cb961773b9bfb4ef65490411a00e7202` (Git tree, not the working directory) |
| Contract | `docs/SERVERLESS-RELEASE-CONTRACT.md` at `2ad40c5f78eb53c0e839468a3ad63ff4cb6b123a`; blob `41f0b5f28ed8063d005d57fb9d6d7ac0c6cca0d3` |
| Local review EFI SHA-256 | `2b0cd68108ac996bec560116906d57b63317bb39f4d2a5726259df01f7585da2` (after KPTI stamping; not selected for deployment) |
| Physical host, device and firmware inventory | Not provided |
| Intended admission stage | Not selected by release owner |

| Assumption or exclusion | Evidence available and remaining exposure | Release owner | Independent security reviewer |
|---|---|---|---|
| CPU, IOMMU and device completion semantics | The QEMU runs for `97c4b44` exercised Intel and AMD interrupt remapping. Those runs do not establish physical device completion or reset behavior. | Pending | Pending |
| Compiler and linked artifact implement verified semantics | The local review EFI passed soft-float and KPTI image checks (29 entry stubs, 8 reviewed data statics). These checks do not prove general compiler correctness or bind all source proofs to this image. | Pending | Pending |
| Trusted firmware, host operator and control plane; physical attacks excluded | No candidate-specific inventory or signed acceptance of this trust assumption is attached. | Pending | Pending |
| Residual timing/cache channels and tenant placement restrictions | No approved placement restriction or acceptance of residual exposure is attached. | Pending | Pending |

Before signing, pin the missing inputs. For each row both people must record their name, date, decision, restrictions and approval reference. Preserve disagreements. Changing the source, image, hardware configuration or admission stage requires reviewing the record against the new inputs; do not carry approvals forward implicitly.

Local build record: clean Git archive of the source above, `scripts/build-usertests.sh`, release `boot-uefi` for `x86_64-unknown-uefi`, `RK_REQUIRE_IOMMU=1`, `RUSTFLAGS=-C target-cpu=x86-64-v3`, no optional Cargo features requested. Offline dependency resolution produced a Cargo.lock with SHA-256 `b348972dc7f6b6be892f61ddce6bf431430d453c3444f1819cfc743287401b3e`. Rust compiler: `58cf8f9c35b355199727627d07ae34a4e2846d67`. Local evidence directory: `scope-efi.b9nhEfyB`. The EFI was hashed after `check-kpti-image.py --selftest --stamp`; this was one build, not a reproducible-build comparison or hardware run.
