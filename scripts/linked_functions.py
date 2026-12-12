"""Read linked CodeView procedure ranges, not inferred public-symbol extents."""

import pathlib
import re
import subprocess
from collections.abc import Iterable


_HEADER = re.compile(r"\s*[0-9]+\s*\|\s*(\S+)")
_PROC = re.compile(r"\s*\[size = [0-9]+\]\s+`(.+)`\s*")
_RANGE = re.compile(
    r"\s*parent = [0-9]+, end = [0-9]+, addr = ([0-9]+):([0-9]+), code size = ([0-9]+)\s*"
)


def _parse(lines: Iterable[str]) -> list[tuple[int, int, int, str]]:
    records = []
    stream = iter(lines)
    for line in stream:
        header = _HEADER.match(line)
        if not header:
            continue
        kind = header[1]
        if kind in {"S_FRAMEPROC", "S_PROCREF", "S_LPROCREF", "S_PROC_ID_END"}:
            continue
        if kind not in {"S_LPROC32", "S_GPROC32", "S_LPROC32_ID", "S_GPROC32_ID"}:
            if "PROC" in kind or "UNKNOWN" in kind:
                raise ValueError(f"unsupported PDB symbol: {kind}")
            continue
        name = _PROC.fullmatch(line, header.end())
        span = _RANGE.fullmatch(next(stream, ""))
        if not name or not name[1].strip() or not span:
            raise ValueError(f"incomplete PDB procedure: {line.strip()}")
        # llvm-pdbutil prints zero-padded decimal section numbers and offsets.
        section, offset, length = map(int, span.groups())
        if not 0 < section <= 0xffff or not length or offset + length > 1 << 32:
            raise ValueError(f"invalid PDB procedure range: {span[0].strip()}")
        records.append((section, offset, length, name[1]))
    if not records:
        raise ValueError("no native procedures in PDB symbol dump")
    return records


def extract(pdb: pathlib.Path) -> list[tuple[int, int, int, str]]:
    """Return (one-based section, relative offset, byte length, raw name) in dump order."""
    # Inline annotations can dwarf the executable, so stream the dump.
    cmd = ["llvm-pdbutil", "dump", "--symbols", str(pdb.resolve())]
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, encoding="utf-8") as proc:
        assert proc.stdout is not None
        records = _parse(proc.stdout)
        if proc.wait():
            raise subprocess.CalledProcessError(proc.returncode, cmd)
        return records


def selftest() -> None:
    header = "  280 | S_LPROC32 [size = 64] `a::b<T, U>`"
    span = "    parent = 0, end = 444, addr = 0010:0128, code size = 69"
    valid = [header, span, "  344 | S_FRAMEPROC [size = 32]"]
    pair = valid + [header.replace("LPROC32", "GPROC32"), span]
    if _parse(pair) != [(10, 128, 69, "a::b<T, U>")] * 2:
        raise AssertionError("lost a procedure or misread decimal range/name")
    for bad in (
        [], [header], [header.split("`")[0], span], [header, header, span],
        [header.replace("LPROC32", "LPROCMIPS"), span],
        [header, span.replace("0010", "0000")], [header, span.replace("69", "0")],
        [header, span.replace("0128", "4294967295")], [header, span.split(", code")[0]],
    ):
        try:
            _parse(valid + bad if bad else [])
        except ValueError:
            continue
        raise AssertionError(f"accepted incomplete or unsupported dump: {bad}")
