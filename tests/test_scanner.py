import os
import socket
import sys
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import scanner  # noqa: E402


class FakeService:
    """A tiny TCP server on localhost that sends a banner and closes."""

    def __init__(self, banner: bytes):
        self.banner = banner
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                if self.banner:
                    conn.sendall(self.banner)

    def close(self):
        self.sock.close()


def free_port() -> int:
    """A port that nothing is listening on (bind, read the number, release)."""
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ParsePortsTests(unittest.TestCase):
    def test_list_and_range(self):
        self.assertEqual(scanner.parse_ports("22, 80,8000-8002"), [22, 80, 8000, 8001, 8002])

    def test_duplicates_and_reversed_range(self):
        self.assertEqual(scanner.parse_ports("5-3,4"), [3, 4, 5])

    def test_out_of_range(self):
        for bad in ["0", "65536", "1-70000"]:
            with self.assertRaises(ValueError):
                scanner.parse_ports(bad)

    def test_empty(self):
        with self.assertRaises(ValueError):
            scanner.parse_ports(" , ")

    def test_not_a_number(self):
        with self.assertRaises(ValueError):
            scanner.parse_ports("ssh")


class BannerTests(unittest.TestCase):
    def test_strips_control_characters(self):
        self.assertEqual(scanner.clean_banner(b"SSH-2.0-OpenSSH_9.6\r\n\x00"), "SSH-2.0-OpenSSH_9.6")

    def test_http_keeps_status_and_server(self):
        raw = b"HTTP/1.1 200 OK\r\nDate: x\r\nServer: nginx/1.24.0\r\n\r\n"
        self.assertEqual(scanner.clean_banner(raw), "HTTP/1.1 200 OK | Server: nginx/1.24.0")

    def test_truncates(self):
        self.assertTrue(scanner.clean_banner(b"A" * 200).endswith("..."))


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.service = FakeService(b"SSH-2.0-TestServer_1.0\r\n")

    def tearDown(self):
        self.service.close()

    def test_open_port_with_banner(self):
        r = scanner.scan_port("127.0.0.1", self.service.port, timeout=1.0)
        self.assertEqual(r.state, "open")
        self.assertEqual(r.banner, "SSH-2.0-TestServer_1.0")
        self.assertEqual(r.service, "ssh")  # identified from banner, not port

    def test_closed_port(self):
        r = scanner.scan_port("127.0.0.1", free_port(), timeout=1.0)
        self.assertEqual(r.state, "closed")

    def test_scan_many_ports_in_parallel(self):
        closed = free_port()
        results = scanner.scan("127.0.0.1", [closed, self.service.port], timeout=1.0, workers=4)
        states = {r.port: r.state for r in results}
        self.assertEqual(states[self.service.port], "open")
        self.assertEqual(states[closed], "closed")

    def test_risky_port_warning(self):
        self.assertIn(23, scanner.RISKY)

    def test_cli_bad_ports(self):
        self.assertEqual(scanner.main(["127.0.0.1", "-p", "99999"]), 2)


if __name__ == "__main__":
    unittest.main()
