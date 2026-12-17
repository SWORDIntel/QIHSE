"""Fail-closed browser preview shape and size checks (no network needed)."""

import unittest
from types import SimpleNamespace as Reply

from qihse.browser.keyspace import fetch
from qihse.controller import ControllerServerError


class Fleet:
    def __init__(self, kind, reply):
        self.kind = kind
        self.reply = reply

    def owner_for_key(self, key):
        return 0

    def call(self, node, command, *args):
        if command == "TYPE":
            return Reply(kind="simple", value=self.kind.encode())
        return self.reply


class PreviewBounds(unittest.TestCase):
    def test_malformed_pairs_and_oversized_collections_fail_closed(self):
        cases = (
            ("hash", Reply(kind="array", items=[Reply(kind="bulk", value=b"orphan")])),
            ("set", Reply(kind="array", items=[Reply(kind="bulk", value=b"x" * (1024 * 1024 + 1))])),
            ("set", Reply(kind="array", items=[Reply(kind="bulk", value=b"x")] * 1025)),
            ("list", Reply(kind="simple", value=b"not an array")),
        )
        for kind, reply in cases:
            with self.subTest(kind=kind, size=len(getattr(reply, "items", []))):
                result = fetch(Fleet(kind, reply), "public:key")
                self.assertEqual(result["error"]["error_class"], "BRIDGE_CLIENT")
                self.assertNotIn("preview", result)

    def test_server_refusal_preserves_class_without_preview(self):
        class Refused(Fleet):
            def call(self, node, command, *args):
                if command == "TYPE":
                    return super().call(node, command, *args)
                raise ControllerServerError("NOPERM", "SCI denied")

        result = fetch(Refused("hash", None), "classified:key")
        self.assertEqual(result["error"]["error_class"], "NOPERM")
        self.assertNotIn("preview", result)


if __name__ == "__main__":
    unittest.main()
