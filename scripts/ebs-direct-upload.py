#!/usr/bin/env python3
"""Upload a raw disk image's non-zero 512 KiB blocks to an EBS Direct snapshot.

usage: ebs-direct-upload.py IMG SNAPSHOT_ID REGION [JOBS]
Prints the number of uploaded blocks (for complete-snapshot). Uses the aws CLI
in parallel (no boto3 dependency) with per-block exponential-backoff retries.
"""
import base64
import concurrent.futures as cf
import hashlib
import os
import subprocess
import sys
import tempfile
import time

BLOCK = 512 * 1024


def put(img, snap, region, idx):
    with open(img, "rb") as f:
        f.seek(idx * BLOCK)
        chunk = f.read(BLOCK)
    chunk += bytes(BLOCK - len(chunk))
    csum = base64.b64encode(hashlib.sha256(chunk).digest()).decode()
    with tempfile.NamedTemporaryFile() as tf:
        tf.write(chunk)
        tf.flush()
        err = b""
        for attempt in range(10):
            r = subprocess.run(
                ["aws", "ebs", "put-snapshot-block", "--region", region,
                 "--snapshot-id", snap, "--block-index", str(idx),
                 "--block-data", tf.name, "--data-length", str(BLOCK),
                 "--checksum", csum, "--checksum-algorithm", "SHA256"],
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            if r.returncode == 0:
                return
            err = r.stderr
            time.sleep(min(2 ** attempt, 30))
    raise SystemExit(f"put-snapshot-block {idx} failed after retries: {err.decode(errors='replace').strip()}")


def main():
    img, snap, region = sys.argv[1:4]
    jobs = int(sys.argv[4]) if len(sys.argv) > 4 else 24
    zeros = bytes(BLOCK)
    idxs = []
    with open(img, "rb") as f:
        i = 0
        while chunk := f.read(BLOCK):
            if chunk.rstrip(b"\0") and chunk != zeros[: len(chunk)]:
                idxs.append(i)
            i += 1
    done = 0
    with cf.ThreadPoolExecutor(jobs) as ex:
        for fut in cf.as_completed([ex.submit(put, img, snap, region, i) for i in idxs]):
            fut.result()
            done += 1
            if done % 200 == 0:
                print(f"[ebs-upload] {done}/{len(idxs)} blocks", file=sys.stderr)
    print(len(idxs))


if __name__ == "__main__":
    main()
