"""Require one bounded post-teardown DMA ledger in the guest verdict."""
import argparse, re, sys

parser = argparse.ArgumentParser()
parser.add_argument('log')
parser.add_argument('--bios', action='store_true')
parser.add_argument('--backend', choices=['VT-d', 'AMD-Vi'])
args = parser.parse_args()
records = []
bios = []
with open(args.log, 'rb') as stream:
    rows = []
    for line in stream:
        if args.backend and any(marker in line for marker in (
                b'class 010802', b'IOMMU: attached', b'blocked NVMe DMA to unmapped frame',
                b'[verdict]', b'DMA untranslated', b'fail-closed')):
            records.append(line)
        if b'legacy BIOS boot' in line:
            bios.append(line)
        if not line.startswith(b'[verdict] '):
            continue
        body = line[:-1].removesuffix(b'\r')
        if not line.endswith(b'\n') or b'\r' in body:
            sys.exit('FAIL: malformed DMA verdict record framing')
        rows.append(body.split())
if args.bios and (len(bios) != 1 or not re.fullmatch(
        rb'\[rust-kernel\] legacy BIOS boot via Multiboot2 \(high half: image at 0xffff[89a-f][0-9a-f]{11}\)\r?\n', bios[0])):
    sys.exit('FAIL: expected one complete BIOS high-half receipt')
fields = [field for row in rows for field in row if field.startswith(b'dma_ledger=')]
if len(rows) != 1 or len(fields) != 1:
    sys.exit('FAIL: expected one verdict with one DMA ledger')
m = re.fullmatch(rb'dma_ledger=(0|[1-9][0-9]{0,19})/([1-9][0-9]{0,19})', fields[0])
if not m:
    sys.exit('FAIL: malformed DMA ledger')
used, capacity = map(int, m.groups())
if max(used, capacity) >= 1 << 64:
    sys.exit('FAIL: malformed DMA ledger (counter exceeds u64)')
if used > min(capacity, 64):
    sys.exit(f'FAIL: inconsistent or excessive retained grants: {used}/{capacity}')

def check_fixture(backend):
    # Single controller plus e1000. Never infer NVMe attachment from the NIC.
    def require(ok):
        if not ok:
            sys.exit('FAIL: inconsistent IOMMU receipt')

    for key, value in [(b'iommu', backend), (b'attached', b'2'),
                       (b'nvme_ok', b'1'), (b'nvme_disabled', b'0')]:
        prefix = key + b'='
        require([f for f in rows[0] if f.startswith(prefix)] == [prefix + value])
    bdf = rb'([0-9a-f]{2}:[01][0-9a-f]\.[0-7])'
    suffix = rb' \(AMD-Vi\)' if backend == b'AMD-Vi' else b''
    pci = rb'\[pci\] ' + bdf + rb' [0-9a-f]{4}:[0-9a-f]{4} class 010802 bar0=0x[0-9a-f]+'
    attach = rb'\[rust-kernel\] IOMMU: attached ' + bdf + rb' to domain ([1-9][0-9]{0,4})' + suffix
    blocked = (rb'\[rust-kernel\] IOMMU ok: ' + backend +
               rb' blocked NVMe DMA to unmapped frame \(([1-9][0-9]{0,19}) fault\(s\) recorded\)')
    require(len(records) == 5)
    device, first, second, fault, verdict = records
    nvme = re.fullmatch(pci + rb'\r?\n', device)
    require(nvme and verdict.startswith(b'[verdict] '))
    domains = {}
    for line in (first, second):
        match = re.fullmatch(attach + rb'\r?\n', line)
        require(match and int(match[2]) <= 65535)
        domains[match[1]] = match[2]
    require(nvme[1] in domains and len(set(domains.values())) == 2)
    match = re.fullmatch(blocked + rb'\r?\n', fault)
    require(match and int(match[1]) < 1 << 64)


if args.backend:
    check_fixture(args.backend.encode())
print(f'DMA ledger within teardown budget: {used}/{capacity}')
