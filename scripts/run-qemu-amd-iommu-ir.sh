#!/usr/bin/env bash
# AMD-Vi interrupt remapping acceptance: amd-iommu with intremap=on (QEMU then
# honours DTE.IV/IntCtl and the IRT). Every DTE carries IV=1, IntCtl=abort and
# an empty IRT; the full suite (which polls, no device MSIs) must still pass.
set -euo pipefail
AMD_IOMMU_MODE=amdir exec "$(dirname "${BASH_SOURCE[0]}")/run-qemu-amd-iommu.sh"
