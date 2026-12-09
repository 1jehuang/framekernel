# Scope review worksheet: abbc8fc (unsigned)

**Disposition: not approved for mutually untrusted tenants.** This worksheet pins a source revision for review; it does not select a production image or authorize measurement or deployment.

| Input | Value |
|---|---|
| Source commit | `abbc8fc9cb961773b9bfb4ef65490411a00e7202` (Git tree, not the working directory) |
| Contract | `docs/SERVERLESS-RELEASE-CONTRACT.md` at `2ad40c5f78eb53c0e839468a3ad63ff4cb6b123a`; blob `41f0b5f28ed8063d005d57fb9d6d7ac0c6cca0d3` |
| Candidate EFI SHA-256 | Not pinned; do not substitute an EFI from a prior QEMU run |
| Physical host, device and firmware inventory | Not provided |
| Intended admission stage | Not selected by release owner |

| Assumption or exclusion | Evidence available and remaining exposure | Release owner | Independent security reviewer |
|---|---|---|---|
| CPU, IOMMU and device completion semantics | The QEMU runs for `97c4b44` exercised Intel and AMD interrupt remapping. Those runs do not establish physical device completion or reset behavior. | Pending | Pending |
| Compiler and linked artifact implement verified semantics | No mapping from this candidate's proof inputs to a pinned release EFI is attached. | Pending | Pending |
| Trusted firmware, host operator and control plane; physical attacks excluded | No candidate-specific inventory or signed acceptance of this trust assumption is attached. | Pending | Pending |
| Residual timing/cache channels and tenant placement restrictions | No approved placement restriction or acceptance of residual exposure is attached. | Pending | Pending |

Before signing, pin the missing inputs. For each row both people must record their name, date, decision, restrictions and approval reference. Preserve disagreements. Changing the source, image, hardware configuration or admission stage requires reviewing the record against the new inputs; do not carry approvals forward implicitly.
