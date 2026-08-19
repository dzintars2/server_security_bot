import json
import tempfile
from pathlib import Path
from unittest import TestCase

from monitor.parsers import AccessLogParser, ErrorLogParser, LogTailer, public_ip


class ParserTests(TestCase):
    def test_access_parser_extracts_safe_fields_and_discards_query(self):
        line = json.dumps({
            "time": "2026-08-19T10:00:00Z", "client_ip": "8.8.8.8",
            "host": "example.test", "method": "GET",
            "path": "/wp-login.php?token=secret", "status": 404,
            "bytes": 12, "user_agent": "curl/8.0", "duration_ms": 18,
        })
        event = AccessLogParser().parse(line)
        self.assertEqual(event.ip, "8.8.8.8")
        self.assertEqual(event.path, "/wp-login.php")
        self.assertEqual(event.status, 404)
        self.assertEqual(event.user_agent_class, "cli")

    def test_parser_rejects_private_and_invalid_addresses(self):
        with self.assertRaises(ValueError):
            public_ip("127.0.0.1")
        with self.assertRaises(ValueError):
            public_ip("not-an-ip")

    def test_tailer_recovers_from_rotation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.json"
            path.write_text("one\n")
            tailer = LogTailer(path)
            self.assertEqual(tailer.read_new_lines(), ["one"])
            path.rename(Path(directory) / "access.json.1")
            path.write_text("two\n")
            self.assertEqual(tailer.read_new_lines(), ["two"])

    def test_error_parser_extracts_client_and_category(self):
        event = ErrorLogParser().parse("[error] [client 8.8.8.8:4212] File not found: /var/www/.env")
        self.assertEqual(event, ("8.8.8.8", "server_error"))

    def test_error_parser_supports_ipv6_client(self):
        event = ErrorLogParser().parse("[error] [client 2001:4860:4860::8888] timeout")
        self.assertEqual(event, ("2001:4860:4860::8888", "timeout"))
