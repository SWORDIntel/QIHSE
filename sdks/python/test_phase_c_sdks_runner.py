"""Exercise the standalone SDK assertions without aborting pytest collection."""

import os
from pathlib import Path
import re
import subprocess
import sys


def test_phase_c_sdk_standalone():
    script = Path(__file__).with_name("test_phase_c_sdks.py")
    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=script.parent,
        env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    summary = re.search(r"Phase C SDK Tests: (\d+) passed, 0 failed", result.stdout)
    assert summary and int(summary.group(1)) > 0, result.stdout
