import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
APP_DIR = ROOT / "app"
sys.path.insert(0, str(APP_DIR))

import ssrf


class MockResponse:
    status = 302

    def getheader(self, name):
        if name == "Location":
            return "http://127.0.0.1:5000/"
        return None

    def read(self, size):
        return b""


class MockConnection:
    def __init__(self, *args, **kwargs):
        self.closed = False

    def request(self, *args, **kwargs):
        return None

    def getresponse(self):
        return MockResponse()

    def close(self):
        self.closed = True


class SSRFRedirectTest(unittest.TestCase):
    @patch.object(ssrf.socket, "getaddrinfo")
    @patch.object(ssrf, "PinnedHTTPSConnection")
    def test_redirect_to_loopback_is_revalidated(
        self,
        mock_https_connection,
        mock_getaddrinfo,
    ):
        mock_getaddrinfo.return_value = [
            (2, 1, 6, "", ("93.184.216.34", 443))
        ]
        mock_https_connection.return_value = MockConnection()

        with self.assertRaisesRegex(
            ValueError,
            "Private, loopback, and link-local destinations are not allowed",
        ):
            ssrf.fetch_attachment_url("https://example.com/")

        mock_https_connection.assert_called_once()

        connect_host = mock_https_connection.call_args.args[0]
        self.assertEqual(connect_host, "93.184.216.34")

        attempted_hosts = [
            call.args[0]
            for call in mock_https_connection.call_args_list
        ]
        self.assertNotIn("127.0.0.1", attempted_hosts)
        self.assertNotIn("localhost", attempted_hosts)


if __name__ == "__main__":
    unittest.main()
