#!/usr/bin/env python3
"""Regression tests for cluster-daemon and fan-agent make wiring.

The daemon links libqihse.so, so it must be rebuilt whenever the library is
relinked and staged into bin/ (the directory the systemd units exec). Wiring
the daemon to the phony `lib` aggregator instead of $(LIB_TARGET) hides that
dependency, and the previous failure mode was a stale daemon left running in
front of a rebuilt library.
"""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MAKEFILE = ROOT / "Makefile"


def rule_lines(text, target):
    """Return the dependency line for `target`, ignoring recipes."""
    pattern = re.compile(r"^" + re.escape(target) + r"\s*:(.*)$", re.MULTILINE)
    match = pattern.search(text)
    return match.group(1).strip() if match else None


class DaemonBuildWiringTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not MAKEFILE.is_file():
            raise unittest.SkipTest("Makefile not present")
        cls.text = MAKEFILE.read_text()

    def test_cluster_daemon_depends_on_real_library_artifact(self):
        deps = rule_lines(self.text, "qihse-cluster-daemon")
        self.assertIsNotNone(deps, "no qihse-cluster-daemon target")
        self.assertIn("$(LIB_TARGET)", deps)
        self.assertIn("tools/qihse_cluster_daemon.c", deps)
        # `lib` is a phony aggregator: depending on it relinks on every make.
        self.assertNotRegex(deps, r"(^|\s)lib(\s|$)")

    def test_daemons_target_stages_both_binaries(self):
        deps = rule_lines(self.text, "daemons")
        self.assertIsNotNone(deps, "no daemons target")
        self.assertIn("bin/qihse-cluster-daemon", deps)
        self.assertIn("bin/qihse-fan-agent", deps)

    def test_bin_staging_targets_exist(self):
        self.assertIsNotNone(rule_lines(self.text, "bin/qihse-cluster-daemon"))
        fan = rule_lines(self.text, "bin/qihse-fan-agent")
        self.assertIsNotNone(fan)
        self.assertIn("tools/fleet/qihse-fan-agent.py", fan)

    def test_daemons_are_part_of_default_and_install_builds(self):
        for target in ("all", "build", "install-runtime"):
            deps = rule_lines(self.text, target)
            self.assertIsNotNone(deps, f"no {target} target")
            self.assertIn("daemons", deps.split(), f"{target} must build daemons")


if __name__ == "__main__":
    unittest.main()
