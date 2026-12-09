# Local retirement checks at ecff774b

The three checks used the same source commit, `ecff774b1c832f9f1dd1eebb0619e3d84481a9d6`, not the same binary or boot. They answer different questions:

- `intel.txt` and `amd.txt`: reset confirmation released the NVMe probe pin and grant in QEMU. With confirmation withheld, the driver retained both and refused retries. The host checked the emulated disk after guest exit.
- `ena.txt`: Kani checked the software predicate for interpreting a probe. The baseline passed; each of four deliberately altered predicates failed its specified assertion. No ENA device supplied the observations.
- `shared-leaf.txt`: four-vCPU QEMU checked page retirement against missing, wrong-root, and covering acknowledgements, including an alias and an adjacent mapping. This is not a physical TLB trace.

`original.sha256` identifies the eight original runner outputs. The NVMe and ENA text files are excerpts, not the inputs to that hash manifest. The shared-leaf file is the complete `retire.log` output. No signer, physical DMA drain, or release approval is established.

To check the complete shared-leaf record from the repository root, without rebuilding or booting a guest:

```sh
(cd docs/evidence/retirement-ecff774 && awk '$2 == "retire.log" {print $1 "  shared-leaf.txt"}' original.sha256 | sha256sum --check --strict -)
```

This checks only the committed full record. To check all eight original outputs, collect the named files in one directory and run `sha256sum --check --strict /path/to/original.sha256` from that directory. The excerpts cannot substitute for missing originals.

To repeat locally from a checkout at the exact commit above:

```sh
bash scripts/run-qemu-nvme-command-timeout.sh intel
bash scripts/run-qemu-nvme-command-timeout.sh amd
bash scripts/check-ena-verdict-proof.sh HEAD
bash scripts/run-qemu-shared-leaf-retirement.sh
```
