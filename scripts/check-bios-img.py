#!/usr/bin/env python3
"""Check build-bios-img.sh output MBR/GPT fields against the stock AL2 legacy-BIOS layout."""
import os, struct, sys, zlib

img, layout = sys.argv[1], sys.argv[2]
n = os.path.getsize(img) // 512
f = open(img, "rb")
d = f.read(34 * 512)
def fail(m): sys.exit(f"check-bios-img: FAIL {m}")
if d[510:512] != b"\x55\xaa": fail("no 0x55AA signature")
core_lba = struct.unpack_from("<Q", d, 0x5C)[0]
if d[0x66:0x68] != b"\x90\x90": fail("boot.img drive check not NOPed")
f.seek(core_lba * 512); core = f.read(512)
if struct.unpack_from("<Q", core, 0x1F4)[0] != core_lba + 1: fail("diskboot blocklist start != core LBA+1")
if struct.unpack_from("<H", core, 0x1FC)[0] == 0: fail("diskboot blocklist length 0")
pe = d[0x1BE:0x1CE]
if any(d[0x1CE:0x1FE]): fail("extra MBR partition entries")
if layout in ("gpt", "hybrid"):
    if core_lba != 2048: fail(f"core LBA {core_lba} != 2048")
    if pe[0] != 0: fail("pMBR active flag set")
    if pe[1:4] != b"\x00\x02\x00" or pe[4] != 0xEE or pe[5:8] != b"\xff\xff\xff": fail(f"pMBR CHS/type {pe.hex()}")
    start, size = struct.unpack_from("<II", pe, 8)
    if start != 1 or size != min(n - 1, 0xFFFFFFFF): fail(f"pMBR start/size {start}/{size} disk {n}")
    h = d[512:604]
    if h[:8] != b"EFI PART": fail("no GPT header")
    alt, first, last = struct.unpack_from("<QQQ", h, 32)
    if alt != n - 1: fail(f"backup GPT LBA {alt} != {n-1}")
    hc = bytearray(h); hc[16:20] = b"\0\0\0\0"
    if zlib.crc32(hc) != struct.unpack_from("<I", h, 16)[0]: fail("GPT header CRC")
    e = d[1024:1152]
    s0, e0 = struct.unpack_from("<QQ", e, 32)
    if s0 != 4096 or e0 != last: fail(f"partition 1 {s0}..{e0} (last usable {last})")
    if any(d[1152:1152 + 128]): fail("unexpected second GPT partition (bios_grub)")
    esp = bytes.fromhex("28732AC11FF8D211BA4B00A0C93EC93B")
    if layout == "hybrid":
        if e[:16] != esp: fail("hybrid partition 1 is not an EFI System Partition")
        import subprocess
        ls = subprocess.run(["mdir", "-b", "-i", f"{img}@@{4096*512}", "::/EFI/BOOT"], capture_output=True, text=True).stdout
        if "BOOTX64.EFI" not in ls.upper(): fail("hybrid ESP lacks /EFI/BOOT/BOOTX64.EFI")
    elif e[:16] == esp: fail("gpt layout partition 1 unexpectedly ESP")
    if core_lba + struct.unpack_from("<H", core, 0x1FC)[0] >= 4096: fail("core.img overlaps partition")
else:
    if core_lba != 1: fail(f"core LBA {core_lba} != 1")
    if pe[0] != 0x80: fail("MBR partition not active")
    start, size = struct.unpack_from("<II", pe, 8)
    if start != 2048 or start + size > n: fail(f"MBR partition {start}/{size} disk {n}")
print(f"check-bios-img: OK ({layout}, {n} sectors, core.img LBA {core_lba})")
