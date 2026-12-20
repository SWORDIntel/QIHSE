#!/usr/bin/env python3
"""Streaming plain, Zstandard and tar.zst CodeGraph import regressions."""
from __future__ import annotations

import argparse
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from test_codegraph_native import git, snapshot


def compress_zstd(data: bytes, dest: Path) -> None:
    with dest.open("wb") as out:
        subprocess.run(["zstd", "-q", "-6", "--long=27", "-c"], input=data, stdout=out, check=True)


def make_tar(entries) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for kind, name, data in entries:
            info = tarfile.TarInfo(name)
            if kind == "file":
                info.size = len(data)
                info.mode = 0o644
                archive.addfile(info, io.BytesIO(data))
            elif kind == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = data
                info.mode = 0o777
                archive.addfile(info)
            elif kind == "dir":
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                archive.addfile(info)
            else:
                raise AssertionError(kind)
    return buffer.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    args = parser.parse_args()
    binary = Path(args.binary).resolve()
    with tempfile.TemporaryDirectory(prefix="qihse-codegraph-stream-") as temp:
        root = Path(temp)

        def make_repo(name: str):
            case = root / name
            repo = case / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src/a.c").write_text("int target(void) { return 1; }\n")
            (repo / "src/b.c").write_text("int caller(void) { return target(); }\n")
            git(repo, "init", "-q")
            git(repo, "add", ".")
            git(repo, "-c", "user.name=StreamTest", "-c",
                "user.email=stream@example.invalid", "commit", "-qm", "baseline")
            env = {**os.environ, "HOME": str(case),
                   "XDG_STATE_HOME": str(case / "state"),
                   "LD_LIBRARY_PATH": str(binary.parent) + ":" +
                   os.environ.get("LD_LIBRARY_PATH", "")}
            return repo, env

        def invoke(binary_path, repo, env, *tokens: str, expect: int = 0) -> dict:
            result = subprocess.run([str(binary_path), *tokens, "--repo", str(repo)],
                                    env=env, capture_output=True, text=True, timeout=90)
            assert result.returncode == expect, (
                tokens, result.returncode, result.stdout, result.stderr)
            return json.loads(result.stdout)

        def import_case(name: str, build, expect: int = 0, query: bool = False):
            repo, env = make_repo(name)
            source = root / name / "graph.qihse.jsonl"
            snapshot(repo, source)
            raw = source.read_bytes()
            candidate = build(root / name, raw)
            result = invoke(binary, repo, env, "import", "--input", str(candidate),
                            "--storage-format", "packed-v4", expect=expect)
            if expect == 0:
                assert result["status"] in ("published", "unchanged"), result
                assert result["nodes"] == 6 and result["edges"] == 5, result
                if query:
                    context = invoke(binary, repo, env, "context", "--symbol", "caller",
                                     "--depth", "1")
                    assert "caller" in {n["symbol"] for n in context["nodes"]}, context
            return result

        # Plain JSONL must continue through the streaming reader unchanged.
        import_case("plain", lambda case, raw: case / "graph.qihse.jsonl", query=True)

        def zstd_case(case: Path, raw: bytes):
            dest = case / "graph.qihse.jsonl.zst"
            compress_zstd(raw, dest)
            return dest

        import_case("zstd", zstd_case, query=True)

        def tar_zst_case(case: Path, raw: bytes):
            dest = case / "bundle.tar.zst"
            data = make_tar([
                ("dir", "snapshots", ""),
                ("file", "snapshots/manifest.txt", b"outside snapshot\n"),
                ("file", "snapshots/graph.qihse.jsonl", raw),
                ("file", "trailing.txt", b"ignored too\n"),
            ])
            compress_zstd(data, dest)
            return dest

        import_case("tar-zst", tar_zst_case, query=True)

        def tar_plain_case(case: Path, raw: bytes):
            dest = case / "bundle.tar"
            dest.write_bytes(make_tar([("file", "graph.qihse.jsonl", raw)]))
            return dest

        import_case("tar-plain", tar_plain_case)

        bundler = Path(__file__).resolve().parents[1] / "tools/qihse_codegraph_bundle.py"

        def bundle_case(case: Path, raw: bytes):
            dest = case / "bundle.tar.zst"
            source = case / "graph.qihse.jsonl"
            subprocess.run([sys.executable, str(bundler), "--input", str(source),
                            "--output", str(dest), "--level", "6"], check=True)
            second = case / "second.tar.zst"
            subprocess.run([sys.executable, str(bundler), "--input", str(source),
                            "--output", str(second), "--level", "6"], check=True)
            assert dest.read_bytes() == second.read_bytes()
            return dest

        import_case("bundle", bundle_case, query=True)

        def corrupt_zstd(case: Path, raw: bytes):
            dest = case / "corrupt.jsonl.zst"
            compress_zstd(raw, dest)
            blob = bytearray(dest.read_bytes())
            blob[-1] ^= 0xFF
            dest.write_bytes(bytes(blob))
            return dest

        import_case("corrupt-zstd", corrupt_zstd, expect=1)

        def tar_duplicate(case: Path, raw: bytes):
            dest = case / "duplicate.tar.zst"
            compress_zstd(make_tar([
                ("file", "a/graph.qihse.jsonl", raw),
                ("file", "b/graph.qihse.jsonl", raw),
            ]), dest)
            return dest

        import_case("tar-duplicate", tar_duplicate, expect=1)

        def tar_link(case: Path, raw: bytes):
            dest = case / "link.tar.zst"
            compress_zstd(make_tar([
                ("symlink", "graph.qihse.jsonl", "elsewhere"),
            ]), dest)
            return dest

        import_case("tar-link", tar_link, expect=1)

        def tar_missing(case: Path, raw: bytes):
            dest = case / "missing.tar.zst"
            compress_zstd(make_tar([("file", "manifest.txt", b"no graph\n")]), dest)
            return dest

        import_case("tar-missing", tar_missing, expect=1)

    print("CodeGraph streaming compressed/tar import: PASS")


if __name__ == "__main__":
    main()
