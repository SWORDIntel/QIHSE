"""CT bus fixture ports must not fall into guarded host UDP service ranges."""

import socket
import unittest
from unittest.mock import patch

from ct_transport_drill import _free_udp_port


class CTFixturePortTests(unittest.TestCase):
    def test_upper_range_and_loopback_delivery(self):
        port = _free_udp_port()
        self.assertGreaterEqual(port, 61000)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", port))
            receiver.settimeout(1)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.sendto(b"ct-bus", ("127.0.0.1", port))
                self.assertEqual(receiver.recvfrom(64)[0], b"ct-bus")

    def test_excludes_and_retries_occupied_port(self):
        occupied = _free_udp_port()
        replacement = _free_udp_port((occupied,))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", occupied))
            with patch("ct_transport_drill.secrets.randbelow",
                       side_effect=[occupied - 61000, replacement - 61000]):
                self.assertEqual(_free_udp_port(), replacement)
            with patch("ct_transport_drill.secrets.randbelow",
                       side_effect=[occupied - 61000, replacement - 61000]):
                self.assertEqual(_free_udp_port((occupied,)), replacement)


if __name__ == "__main__":
    unittest.main()
