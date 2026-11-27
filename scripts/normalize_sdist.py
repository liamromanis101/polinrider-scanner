#!/usr/bin/env python3
"""Rewrite an sdist deterministically (sorted members, fixed mtime/owner, gzip mtime 0).

setuptools stamps generated entries (PKG-INFO, egg-info, top dir) with the
current time. This makes `python -m build` output byte-for-byte reproducible
given the same SOURCE_DATE_EPOCH, so anyone can rebuild a release and compare
against the SLSA provenance digests.

Usage: SOURCE_DATE_EPOCH=... normalize_sdist.py dist/*.tar.gz
"""

import gzip
import io
import os
import sys
import tarfile


def normalize(path: str, epoch: int) -> None:
    with tarfile.open(path, "r:gz") as src:
        members = sorted(src.getmembers(), key=lambda m: m.name)
        payload = {m.name: src.extractfile(m).read() if m.isfile() else None for m in members}
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as dst:
        for m in members:
            m.mtime = epoch
            m.uid = m.gid = 0
            m.uname = m.gname = ""
            m.pax_headers = {}
            m.mode = 0o755 if m.isdir() or (m.mode & 0o111) else 0o644
            data = payload[m.name]
            dst.addfile(m, io.BytesIO(data) if data is not None else None)
    with open(path, "wb") as fh:
        with gzip.GzipFile(filename="", mode="wb", fileobj=fh, mtime=0, compresslevel=9) as gz:
            gz.write(buf.getvalue())


if __name__ == "__main__":
    epoch = int(os.environ["SOURCE_DATE_EPOCH"])
    for p in sys.argv[1:]:
        normalize(p, epoch)
        print(f"normalized {p}")
