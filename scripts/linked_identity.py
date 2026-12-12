"""Match an EFI image to its PDB by RSDS identity, not embedded filename."""

import pathlib
import re
import subprocess


def _dump(path: pathlib.Path, *command: str) -> str:
    try:
        result = subprocess.run(
            [*command, path.absolute()], capture_output=True, text=True, timeout=30
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ValueError(f"{command[0]} failed for {path}: {exc}") from exc
    if result.returncode or result.stderr.strip():
        raise ValueError(f"{command[0]} failed for {path}: {result.stderr.strip()}")
    return result.stdout


def _field(text: str, label: str) -> str:
    values = re.findall(rf"^[ \t]*{label}:[ \t]*(.*)$", text, re.MULTILINE)
    if len(values) != 1:
        raise ValueError(f"expected one {label}, found {len(values)}")
    return values[0].strip()


def _identity(text: str, prefix: str) -> dict:
    guid = _field(text, prefix + 'GUID').upper()
    age = _field(text, prefix + 'Age')
    if not re.fullmatch(r'\{[0-9A-F]{8}(?:-[0-9A-F]{4}){3}-[0-9A-F]{12}\}', guid):
        raise ValueError(f"invalid {prefix}GUID: {guid}")
    if not re.fullmatch(r'[0-9]{1,10}', age) or int(age) > 0xFFFFFFFF:
        raise ValueError(f"invalid {prefix}Age: {age}")
    return {'guid': guid[1:-1], 'age': int(age)}


def _match(directory: str, summary: str) -> dict:
    entries = directory.split('DebugEntry {')[1:]
    views = [entry for entry in entries if _field(entry, 'Type') == 'CodeView (0x2)']
    if len(views) != 1:
        raise ValueError(f"expected one CodeView entry, found {len(views)}")
    if views[0].count('PDBInfo {') != 1:
        raise ValueError('expected one CodeView PDBInfo record')
    info = views[0].split('PDBInfo {')[1]
    if _field(info, 'PDBSignature') != '0x53445352':
        raise ValueError('expected RSDS CodeView signature')
    image = _identity(info, 'PDB')
    symbols = _identity(summary, '')
    if image != symbols:
        raise ValueError(f"CodeView identity mismatch: EFI {image}, PDB {symbols}")
    return image


def check(efi: pathlib.Path, pdb: pathlib.Path) -> dict:
    """Return the shared GUID and age or raise ValueError if not uniquely matched."""
    return _match(
        _dump(efi, 'llvm-readobj', '--coff-debug-directory'),
        _dump(pdb, 'llvm-pdbutil', 'dump', '-summary'),
    )


def selftest() -> None:
    guid = '01234567-89AB-CDEF-0123-456789ABCDEF'
    entry = f'''DebugEntry {{
    Type: CodeView (0x2)
    PDBInfo {{
      PDBSignature: 0x53445352
      PDBGUID: {{{guid}}}
      PDBAge: 17
    }}
  }}\n'''
    summary = f'  GUID: {{{guid.lower()}}}\n  Age: 17\n'
    if _match(entry, summary) != {'guid': guid, 'age': 17}:
        raise AssertionError('unexpected matched identity')
    for directory, pdb in [
        ('', summary), (entry, ''), (entry * 2, summary), (entry, summary * 2),
        (entry.replace('PDBAge: 17', ''), summary),
        (entry.replace('53445352', '00000000'), summary),
        (entry.replace(guid, 'bad'), summary),
        (entry, summary.replace('01234567', '11234567')),
        (entry, summary.replace('17', '18')),
        (entry, summary + 'Age: 17\n'),
        (entry, summary.replace('17', '-1')),
    ]:
        try:
            _match(directory, pdb)
        except ValueError:
            continue
        raise AssertionError(f'accepted invalid identity: {directory!r}, {pdb!r}')
