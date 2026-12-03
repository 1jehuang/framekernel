#!/usr/bin/env python3
"""Append one variable to an empty-ish edk2 OVMF varstore (authenticated
variable format), stdlib only. Used by run-qemu-xboot.sh on hosts without
virt-firmware.

usage: ovmf-set-var.py IN.fd OUT.fd NAME GUID ATTR HEXDATA
"""
import struct
import sys
import uuid

src, dst, name, guid, attr, data = sys.argv[1:7]
fd = bytearray(open(src, "rb").read())
attr = int(attr, 0)
data = bytes.fromhex(data)

# EFI_FIRMWARE_VOLUME_HEADER: ZeroVector[16] FileSystemGuid[16] FvLength u64
# Signature "_FVH" HeaderLength u16 @0x30.
assert fd[0x28:0x2C] == b"_FVH", "not a firmware volume"
hdr_len = struct.unpack_from("<H", fd, 0x30)[0]
store = hdr_len
# VARIABLE_STORE_HEADER: Guid[16] Size u32 Format u8 State u8 Reserved[6]
size = struct.unpack_from("<I", fd, store + 16)[0]
end = store + size
off = store + 28
AUTH_HDR = 60  # StartId State Rsvd Attr MonoCount TimeStamp[16] PubKeyIdx NameSize DataSize Guid
align = lambda x: (x + 3) & ~3
while struct.unpack_from("<H", fd, off)[0] == 0x55AA:
    nsz, dsz = struct.unpack_from("<II", fd, off + 36)
    off = align(off + AUTH_HDR + nsz + dsz)
assert all(b == 0xFF for b in fd[off:off + 256]), "free space not erased"

uname = (name + "\0").encode("utf-16-le")
var = struct.pack("<HBBIQ16sIII16s", 0x55AA, 0x3F, 0, attr, 0, b"\0" * 16, 0,
                  len(uname), len(data), uuid.UUID(guid).bytes_le) + uname + data
assert len(var) == AUTH_HDR + len(uname) + len(data)
assert off + len(var) <= end, "varstore full"
fd[off:off + len(var)] = var
open(dst, "wb").write(fd)
