#!/usr/bin/env python3
"""Check host media after the NVMe command-timeout guest exits."""
import argparse


def check(image):
    with open(image, 'rb') as disk:
        if disk.read(512) != bytes(1 + i % 255 for i in range(512)):
            raise SystemExit('refused NVMe write changed LBA 0')
        disk.seek(6 * 512)
        expected = (bytes([0x39]) * 512, bytes(255 - ((i * 37 + 11) & 255) for i in range(512)), bytes([0x72]) * 512)
        for lba, data in enumerate(expected, 6):
            if disk.read(512) != data:
                raise SystemExit(f'post-reset host readback mismatch at LBA {lba}')
    print('NVMe post-reset host readback: sector 7 updated; sectors 6 and 8 preserved')
    print('NVMe refused write host readback: all 512 seeded bytes at sector 0 preserved')


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    check(parser.parse_args().image)
