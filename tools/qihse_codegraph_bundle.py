#!/usr/bin/env python3
"""Stream a QIHSE CodeGraph JSONL snapshot into a reproducible tar.zst bundle.

The archive contains exactly one regular file member named graph.qihse.jsonl
and is written atomically beside the requested output path. The snapshot's own
authenticated header/trailer checksum remains the authority on its contents.
"""
from __future__ import annotations

import argparse
import os
import stat
import sys
import tarfile
import tempfile
from pathlib import Path


def fail(message: str) -> "NoReturn":
    print(f"qihse-codegraph-bundle: {message}", file=sys.stderr)
    raise SystemExit(1)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", required=True, help="JSONL snapshot input path")
    parser.add_argument("--output", required=True, help="destination tar.zst path")
    parser.add_argument("--level", type=int, default=6, help="Zstd level (1..19)")
    args = parser.parse_args()
    if not 1 <= args.level <= 19:
        fail("--level must be between 1 and 19")
    try:
        import zstandard
    except ImportError:
        fail("the Python zstandard module is required")
    source = Path(args.input)
    destination = Path(args.output)
    try:
        infd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError as exc:
        fail(f"cannot open input: {exc}")
    try:
        info = os.fstat(infd)
        if not stat.S_ISREG(info.st_mode):
            fail("input must be a regular non-symlink file")
        if not destination.parent.is_dir():
            fail("output directory does not exist")
        tmpfd, tmpname = tempfile.mkstemp(prefix=".bundle-", suffix=".tmp",
                                         dir=str(destination.parent))
        try:
            with os.fdopen(infd, "rb", closefd=False) as source_file, \
                 os.fdopen(tmpfd, "wb") as out_file:
                params = zstandard.ZstdCompressionParameters.from_level(
                    args.level, window_log=27, enable_ldm=True,
                    write_checksum=True, write_content_size=True)
                compressor = zstandard.ZstdCompressor(compression_params=params)
                with compressor.stream_writer(out_file, closefd=False) as compressed:
                    with tarfile.open(fileobj=compressed, mode="w|",
                                      format=tarfile.USTAR_FORMAT) as archive:
                        member = tarfile.TarInfo("graph.qihse.jsonl")
                        member.size = info.st_size
                        member.mode = 0o600
                        member.uid = member.gid = 0
                        member.uname = member.gname = ""
                        member.mtime = 0
                        archive.addfile(member, source_file)
                out_file.flush()
                os.fsync(out_file.fileno())
            os.chmod(tmpname, 0o600)
            os.replace(tmpname, destination)
        except Exception:
            try:
                os.unlink(tmpname)
            except OSError:
                pass
            raise
    finally:
        os.close(infd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
