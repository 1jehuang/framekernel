"""Read linked CodeView public labels without inferring function extents."""

import re
import subprocess
from collections.abc import Iterable
from pathlib import Path


_PUBLIC = re.compile(r"\s*[0-9]+\s*\|\s*S_PUB32\s+\[size = [0-9]+\]\s+`(.+)`\s*")
_ADDRESS = re.compile(r"\s*flags = .+, addr = ([0-9]+):([0-9]+)\s*")


def _parse(lines: Iterable[str]) -> list[tuple[int, int, str]]:
    records = []
    stream = iter(lines)
    for line in stream:
        if "|" not in line and "S_PUB" not in line and "addr =" not in line:
            continue
        name = _PUBLIC.fullmatch(line)
        address = _ADDRESS.fullmatch(next(stream, ""))
        if not name or not name[1].strip() or not address:
            raise ValueError(f"invalid PDB public record: {line.strip()}")
        # llvm-pdbutil prints both fields in zero-padded decimal.
        section, offset = map(int, address.groups())
        if not 0 < section <= 0xffff or offset >= 1 << 32:
            raise ValueError(f"invalid PDB public address: {address[0].strip()}")
        records.append((section, offset, name[1]))
    if not records:
        raise ValueError("no public symbols in PDB dump")
    return sorted(records)


def extract(pdb: Path) -> list[tuple[int, int, str]]:
    """Return sorted (one-based section, section-relative offset, raw name) labels."""
    dump = subprocess.check_output(
        ["llvm-pdbutil", "dump", "--publics", str(pdb.resolve())], encoding="utf-8"
    )
    return _parse(dump.splitlines())


def selftest() -> None:
    header = "  40 | S_PUB32 [size = 36] `entry`"
    addr = "    flags = function, addr = 0010:0128"
    alias = header.replace("entry", "alias")
    data = addr.replace("function", "none").replace("0010:0128", "0002:0000")
    if _parse([header, addr, alias, addr, header, data]) != [
        (2, 0, "entry"), (10, 128, "alias"), (10, 128, "entry")
    ]:
        raise AssertionError("incorrect public label ordering, aliases or decimal addresses")
    for bad in (
        [], [header], [addr], [header, header, addr],
        [header.replace("entry", ""), addr], [header.replace("PUB32", "PUB16"), addr],
        [header, addr.replace("0010", "0000")], [header, addr.replace("0010", "65536")],
        [header, addr.replace("0128", "0x80")], [header, addr.replace("0128", "4294967296")],
    ):
        try:
            _parse(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed public dump: {bad}")
