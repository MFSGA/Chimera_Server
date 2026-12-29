"""Run with python3 -m unittest discover -s bench -p test_proxy_io.py."""

import io
import unittest
from unittest.mock import patch

if __package__:
    from . import throughput
    from .proxy_io import DOWNLOAD_GO, SYNC_BYTE, connect_echo, echo_once, measure_throughput
else:
    import throughput
    from proxy_io import DOWNLOAD_GO, SYNC_BYTE, connect_echo, echo_once, measure_throughput


class FragmentedSocket:
    """Deliver at most one byte each time, including control replies."""

    def __init__(self, response):
        self.response = bytearray(response)
        self.sent = []

    def sendall(self, data):
        self.sent.append(bytes(data))

    def recv_into(self, dest):
        if not self.response:
            return 0
        dest[0] = self.response.pop(0)
        return 1


class ProxyIOTest(unittest.TestCase):
    def test_socks_consumes_exact_reply(self):
        for address in (b"\x01" + bytes(4), b"\x03\x01a", b"\x04" + bytes(16)):
            with self.subTest(address=address):
                sock = FragmentedSocket(b"\x05\x00\x05\x00\x00" + address + bytes(2) + SYNC_BYTE)
                connect_echo(sock, 29000)
                self.assertEqual(sock.response, SYNC_BYTE)

    def test_rejected_socks(self):
        for response in (b"\x05\xff", b"\x05\x00\x05\x01\x00\x01"):
            with self.assertRaises(RuntimeError):
                connect_echo(FragmentedSocket(response), 29000)

    def test_fragmented_echo(self):
        data = b"hello" + SYNC_BYTE + DOWNLOAD_GO
        peer = FragmentedSocket(data + DOWNLOAD_GO)
        echo_once(peer, len(data))
        self.assertEqual(peer.sent, [SYNC_BYTE, data])
        client = FragmentedSocket(b"".join(peer.sent))
        self.assertTrue(all(rate > 0 for rate in measure_throughput(client, data)))
        self.assertEqual(client.sent, [data, DOWNLOAD_GO])

    def test_short_or_corrupt_echo(self):
        with self.assertRaisesRegex(EOFError, "2/1024"):
            measure_throughput(FragmentedSocket(SYNC_BYTE + b"xx"), b"x" * 1024)
        with self.assertRaisesRegex(RuntimeError, "mismatch"):
            measure_throughput(FragmentedSocket(SYNC_BYTE + b"x"), b"y")

    def test_control_bytes(self):
        with self.assertRaises(RuntimeError):
            measure_throughput(FragmentedSocket(b"!" + SYNC_BYTE), b"x")
        peer = FragmentedSocket(b"x!")
        with self.assertRaises(RuntimeError):
            echo_once(peer, 1)
        self.assertEqual(peer.sent, [SYNC_BYTE])

    @patch("sys.stderr", new_callable=io.StringIO)
    def test_only_matching_baselines_are_compared(self, stderr):
        sample = dict(label="socks-direct", measurement="verified-echo-v2",
                      total_bytes=1024, runs=3, upload_mbps=80)
        for change in (dict(measurement=None), dict(total_bytes=1), dict(runs=1), {}):
            base = dict(sample, upload_mbps=100, **change)
            result = sample.copy()
            with patch.object(throughput, "load_baseline", return_value={"results": [base]}):
                self.assertEqual(throughput.compare_baseline([result], "unused"), int(not change))
            self.assertEqual("regression_pct" in result, not change)
        self.assertIn("No comparable results", stderr.getvalue())
