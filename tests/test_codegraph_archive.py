#!/usr/bin/env python3
"""Fixture-only safety tests for legacy graph snapshot archival."""
from __future__ import annotations

import importlib.util
import os
import tempfile
import time
from pathlib import Path

import pytest

MODULE = Path(__file__).resolve().parents[1] / "tools" / "qihse_codegraph_archive.py"
spec = importlib.util.spec_from_file_location("qihse_codegraph_archive", MODULE)
archive = importlib.util.module_from_spec(spec)
assert spec.loader
spec.loader.exec_module(archive)


def test_dry_run_preserves_source_and_reports_candidate(capsys):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / archive.NAME
        source.write_bytes(b"fixture snapshot\n" * 100)
        old = time.time() - 40 * 86400
        os.utime(source, (old, old))
        assert archive.main(["--root", str(root)]) == 0
        assert source.exists()
        assert not source.with_name(source.name + ".tar.zst").exists()
        assert "dry-run=True" in capsys.readouterr().out


def test_apply_verifies_archive_and_preserves_source_metadata():
    pytest.importorskip("zstandard")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / archive.NAME
        payload = b"fixture snapshot\n" * 10000
        source.write_bytes(payload)
        source.chmod(0o640)
        old = time.time() - 40 * 86400
        os.utime(source, (old, old))
        expected_mode = source.stat().st_mode & 0o777
        assert archive.main(["--root", str(root), "--apply"]) == 0
        output = source.with_name(source.name + ".tar.zst")
        assert source.read_bytes() == payload
        assert output.stat().st_mode & 0o777 == expected_mode


def test_delete_requires_apply_and_locks_are_skipped(capsys):
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        source = root / archive.NAME
        source.write_bytes(b"fixture")
        with pytest.raises(SystemExit):
            archive.main(["--root", str(root), "--delete-original"])
        old = time.time() - 40 * 86400
        os.utime(source, (old, old))
        source.with_name(source.name + ".lock").touch()
        assert archive.main(["--root", str(root), "--apply"]) == 0
        assert source.exists()
        assert not source.with_name(source.name + ".tar.zst").exists()
        assert "locked" in capsys.readouterr().out
