#!/usr/bin/env python3
"""Safely migrate stale graph.qihse.jsonl snapshots to verified TAR.ZST archives.

Pass one or more explicitly selected registry roots. This utility never scans
repositories recursively and is dry-run unless --apply is supplied. Original
snapshots are retained unless --delete-original is also explicitly supplied.
"""
from __future__ import annotations

import argparse
import os
import stat
import sys
import tarfile
import tempfile
import time
from pathlib import Path


NAME = "graph.qihse.jsonl"


def candidates(roots: list[Path]):
    for root in roots:
        if root.is_symlink() or not root.is_dir():
            continue
        try:
            entries = list(root.iterdir())
        except OSError:
            continue
        for path in entries:
            if path.name == NAME:
                yield path


def locked(path: Path) -> bool:
    return any(p.exists() for p in (path.with_name(path.name + ".lock"),
                                    path.with_name(".graph.qihse.jsonl.lock")))


def sizes(path: Path) -> tuple[int, int]:
    st = path.stat(follow_symlinks=False)
    return st.st_size, st.st_blocks * 512


def archive_verified(source: Path, destination: Path, level: int) -> tuple[int, int]:
    import zstandard

    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open(source, flags)
    tmpname = None
    try:
        before = os.fstat(fd)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("source is not a regular file")
        tfd, tmpname = tempfile.mkstemp(prefix=".graph-archive-", suffix=".tmp",
                                        dir=destination.parent)
        with os.fdopen(tfd, "w+b") as out, os.fdopen(fd, "rb", closefd=False) as src:
            params = zstandard.ZstdCompressionParameters.from_level(
                level, window_log=27, enable_ldm=True, write_checksum=True,
                write_content_size=True)
            compressor = zstandard.ZstdCompressor(compression_params=params)
            with compressor.stream_writer(out, closefd=False) as compressed:
                with tarfile.open(fileobj=compressed, mode="w|", format=tarfile.USTAR_FORMAT) as tar:
                    member = tarfile.TarInfo(NAME)
                    member.size = before.st_size
                    member.mode = stat.S_IMODE(before.st_mode)
                    member.uid, member.gid = before.st_uid, before.st_gid
                    member.mtime = int(before.st_mtime)
                    tar.addfile(member, src)
            out.flush()
            os.fsync(out.fileno())
            out.seek(0)
            with zstandard.ZstdDecompressor().stream_reader(out, closefd=False) as decoded:
                with tarfile.open(fileobj=decoded, mode="r|") as tar:
                    member = tar.next()
                    if not member or member.name != NAME or not member.isfile():
                        raise ValueError("archive member verification failed")
                    extracted = tar.extractfile(member)
                    if extracted is None or member.size != before.st_size:
                        raise ValueError("archive payload is missing or wrong-sized")
                    src.seek(0)
                    while True:
                        a, b = src.read(1024 * 1024), extracted.read(1024 * 1024)
                        if a != b:
                            raise ValueError("archive payload differs from source")
                        if not a:
                            break
                    if tar.next() is not None:
                        raise ValueError("archive contains unexpected members")
            current = os.fstat(fd)
            if (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns) != (
                    before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns):
                raise ValueError("source changed during archive")
            os.fchown(out.fileno(), before.st_uid, before.st_gid)
            os.fchmod(out.fileno(), stat.S_IMODE(before.st_mode))
            os.fsync(out.fileno())
        os.replace(tmpname, destination)
        tmpname = None
        dirfd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
        return before.st_size, destination.stat().st_size
    finally:
        os.close(fd)
        if tmpname:
            try:
                os.unlink(tmpname)
            except FileNotFoundError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, action="append", required=True,
                        help="explicit snapshot registry directory (repeatable)")
    parser.add_argument("--older-than-days", type=int, default=30)
    parser.add_argument("--level", type=int, default=6)
    parser.add_argument("--apply", action="store_true", help="write verified archives")
    parser.add_argument("--delete-original", action="store_true",
                        help="after verified publish, explicitly delete original")
    args = parser.parse_args(argv)
    if args.older_than_days < 1 or not 1 <= args.level <= 19:
        parser.error("age must be positive and zstd level must be 1..19")
    if args.delete_original and not args.apply:
        parser.error("--delete-original requires --apply")
    uid, cutoff = os.getuid(), time.time() - args.older_than_days * 86400
    for path in candidates(args.root):
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_uid != uid or st.st_mtime > cutoff or locked(path):
                print(f"SKIP {path}: symlink/nonregular, recent, locked, or unknown owner")
                continue
            destination = path.with_name(path.name + ".tar.zst")
            if destination.exists() or destination.is_symlink():
                print(f"SKIP {path}: destination already exists")
                continue
            logical, allocated = sizes(path)
            print(f"PLAN {path} -> {destination}; logical={logical} allocated={allocated}; "
                  f"dry-run={not args.apply}")
            if args.apply:
                plain, packed = archive_verified(path, destination, args.level)
                allocated_after = destination.stat().st_blocks * 512
                print(f"VERIFIED {destination}; logical_saving={plain-packed}; "
                      f"allocated_saving={allocated-allocated_after}")
                if args.delete_original:
                    latest = path.lstat()
                    if (latest.st_dev, latest.st_ino, latest.st_size, latest.st_mtime_ns) != (
                            st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
                        raise RuntimeError(f"source changed before deletion: {path}")
                    path.unlink()
                    print(f"DELETED {path}")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"ERROR {path}: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
