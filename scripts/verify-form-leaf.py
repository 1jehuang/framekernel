#!/usr/bin/env python3
"""G16: reject stale ABI/ELF bundles and check frame code in the linked UEFI .text.

Run after FEATURES=hal/form-leaf RELEASE=1 scripts/run-qemu.sh. This checks
byte presence, not call reachability or machine semantics. Each negative test
must fail for its own diagnostic, not merely fail to compile.
"""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-uefi"
ABI = "form_frame_abi.rs"
OBJECTS = ("form_bulk_copy.o", "form_frame_zero.o")


def text(binary, scratch):
    raw = scratch / "text.bin"
    subprocess.run(["objcopy", "-O", "binary", "-j", ".text", binary, raw], check=True)
    data = raw.read_bytes()
    if not data:
        raise SystemExit(f"empty .text: {binary}")
    return data


def check(bundle, target, expected=None):
    env = dict(os.environ, RK_FORM_LEAF_DIR=str(bundle), CARGO_TARGET_DIR=str(target))
    proc = subprocess.run(
        ["rustup", "run", "stable", "cargo", "check", "-p", "hal", "--target", TARGET,
         "--features", "form-leaf"], cwd=ROOT, env=env, capture_output=True, text=True)
    if expected is None:
        if proc.returncode:
            raise SystemExit(proc.stderr)
    elif not proc.returncode or expected not in proc.stderr:
        raise SystemExit(f"expected rejection: {expected}\n{proc.stderr[-1500:]}")
    else:
        print(f"rejected {bundle.name}: {expected}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path, help="directory emitted by x64-obj.sh")
    parser.add_argument("--efi", type=Path, default=ROOT / "target" / TARGET / "release/boot-uefi.efi")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=os.getenv("JCODE_SCRATCH_DIR")) as tmp:
        work = Path(tmp)
        src = args.objects
        if src is None:
            src = work / "generated"
            fl = Path(os.getenv("RK_FORM_LANG_DIR", Path.home() / "form-lang"))
            subprocess.run(["bash", "scripts/x64-obj.sh", src], cwd=fl, check=True)
        target = work / "target"
        check(src.resolve(), target)
        image = text(args.efi, work)
        for obj in OBJECTS:
            code = text(src / obj, work)
            if image.count(code) != 1:
                raise SystemExit(f"expected one exact {obj} in {args.efi} .text")
            print(f"linked {obj}: {len(code)} bytes match")

        def mutant(name):
            dest = work / name
            dest.mkdir()
            for f in (ABI, *OBJECTS):
                shutil.copyfile(src / f, dest / f)
            return dest

        for name, before, after in [("uefi-c", '"sysv64"', '"C"'),
                                    ("wrong-arity", "src_w: u64, ", "")]:
            bundle = mutant(name)
            abi = bundle / ABI
            abi.write_text(abi.read_text().replace(before, after))
            check(bundle, target, "form-leaf: ABI mismatch")
        for obj in OBJECTS:
            bundle = mutant("corrupt-" + obj)
            path = bundle / obj
            data = bytearray(path.read_bytes())
            data[0] ^= 1
            path.write_bytes(data)
            check(bundle, target, f"form-leaf: object mismatch: {obj}")


if __name__ == "__main__":
    main()
