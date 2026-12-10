#!/usr/bin/env python3
"""Prepend the M-lazy-1 `.rk-index` member to a USTAR rootfs tar, in place.

The kernel (crates/kernel/src/lazyfs.rs) mounts an indexed image from this
member alone and pages file bytes in from NVMe on first read, checking each
file's sha256. The result is still a plain tar: eager mounts and Linux
baselines just see one extra file, /.rk-index.

Blob layout (little endian), matching lazyfs::parse_index:
  header  "RKIDX1\\0\\0" | u32 count | u32 0 | u64 body_len
  entry   u8 kind (0 file, 1 dir) | u8 0 | u16 mode | u16 path_len | u16 0
          | u64 size | u64 data sector (relative to the tar's first sector)
          | sha256[32] | path (absolute, UTF-8), zero-padded to 8 bytes
  trailer sha256(header + entries)

usage: rk-tar-index.py ROOTFS.tar
"""
import hashlib
import os
import struct
import sys
import tarfile
import tempfile

NAME = ".rk-index"


def norm(name):
    parts = name.split("/")
    if not name or name.startswith("/") or ".." in parts:
        sys.exit(f"invalid relative tar path: {name!r}")
    return "".join("/" + part for part in parts if part not in ("", "."))


def main(path):
    with open(path, "rb") as src:
        index_source(path, src)


def index_source(path, src):
    skip = 0
    # Sector offsets below address the raw file, not a decompressed stream.
    with tarfile.open(fileobj=src, mode="r:", format=tarfile.USTAR_FORMAT) as tf:
        members = tf.getmembers()
    if members and members[0].name == NAME:
        # Re-index: drop the previous index member.
        m = members.pop(0)
        skip = m.offset_data + ((m.size + 511) // 512) * 512
    ents = []
    for m in members:
        p = norm(m.name)
        if not p:
            continue
        if m.isdir():
            ents.append((1, m.mode & 0o7777, p, 0, 0, b"\0" * 32))
        elif m.type in (tarfile.REGTYPE, tarfile.AREGTYPE):  # guest tarfs regular file
            src.seek(m.offset_data)
            h = hashlib.sha256()
            left = m.size
            while left:
                b = src.read(min(left, 1 << 20))
                if not b:
                    sys.exit(f"{path}: truncated member {m.name}")
                h.update(b)
                left -= len(b)
            ents.append((0, m.mode & 0o7777, p, m.size, m.offset_data - skip, h.digest()))

    def blob(base_sectors):
        body = bytearray(24)
        for kind, mode, p, size, off, sha in ents:
            pb = p.encode()
            rel = base_sectors + off // 512 if kind == 0 else 0
            e = struct.pack("<BBHHHQQ", kind, 0, mode, len(pb), 0, size, rel) + sha + pb
            e += b"\0" * (-len(e) % 8)
            body += e
        body[0:24] = b"RKIDX1\0\0" + struct.pack("<IIQ", len(ents), 0, len(body))
        return bytes(body) + hashlib.sha256(body).digest()

    size = len(blob(0))
    member_sectors = 1 + (size + 511) // 512
    data = blob(member_sectors)
    assert len(data) == size
    ti = tarfile.TarInfo(NAME)
    ti.size = size
    ti.mode = 0o444
    hdr = ti.tobuf(format=tarfile.USTAR_FORMAT)
    assert len(hdr) == 512
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=os.path.dirname(os.path.abspath(path)), prefix=".rk-index-", delete=False
        ) as out:
            tmp = out.name
            out.write(hdr)
            out.write(data + b"\0" * (-size % 512))
            src.seek(skip)
            while True:
                b = src.read(8 << 20)
                if not b:
                    break
                out.write(b)
            out.flush()
            os.fchmod(out.fileno(), os.fstat(src.fileno()).st_mode & 0o777)
        # Detect an already replaced input; this is not a compare-and-swap.
        if not os.path.samestat(os.stat(path), os.fstat(src.fileno())):
            raise OSError("input archive replaced during indexing")
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp is not None:
            os.unlink(tmp)
    print(f"rk-tar-index: {path}: {len(ents)} entries, index {size} B")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    main(sys.argv[1])
