import json
import tempfile
from pathlib import Path
from unittest.mock import patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import TestCase, override_settings
from django.utils import timezone

from monitor.models import Block, LogCursor
from monitor.management.commands.worker import Command
from monitor.parsers import LogTailer


class WorkerCommandTests(TestCase):
    def test_log_cursor_path_fits_mysql_utf8mb4_unique_index(self):
        self.assertLessEqual(LogCursor._meta.get_field("path").max_length * 4, 3072)

    def test_once_reads_access_log_and_creates_shadow_block(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.json"
            record = {"time": timezone.now().isoformat(), "client_ip": "8.8.8.8", "host": "example", "method": "GET", "path": "/wp-login.php", "status": 404, "user_agent": "curl"}
            path.write_text("".join(json.dumps(record) + "\n" for _ in range(25)))
            with override_settings(SECURITY_LOG_PATH=str(path), SECURITY_ERROR_LOG_PATH=str(path) + ".missing", SECURITY_MODE="shadow"):
                call_command("worker", "--once", "--from-start", verbosity=0)
            self.assertEqual(Block.objects.get(ip_address="8.8.8.8").status, "shadow")

    def test_whitelist_sync_runs_before_event_processing(self):
        order = []
        class Engine:
            mode = "shadow"
            def process(self, ip, events):
                order.append("process")
        with tempfile.TemporaryDirectory() as directory:
            access = Path(directory) / "access.json"
            error = Path(directory) / "error.log"
            access.write_text(json.dumps({"time": timezone.now().isoformat(), "client_ip": "8.8.8.8", "path": "/", "status": 200}) + "\n")
            error.write_text("")
            with override_settings(SECURITY_LOG_PATH=str(access), SECURITY_ERROR_LOG_PATH=str(error), WHITELIST_VIEW_DSN="mysql://x", WHITELIST_VIEW_NAME="good_ips_view"):
                with patch("monitor.management.commands.worker.WhitelistViewSync.fetch_and_apply", side_effect=lambda *args: order.append("sync")):
                    Command()._run_once(LogTailer(access), LogTailer(error), Engine(), None, None)
        self.assertLess(order.index("sync"), order.index("process"))

    @override_settings(SECURITY_MODE="enforce", CF_ACCOUNT_ID="", CF_ZONE_ID="", CF_API_TOKEN="")
    def test_enforce_mode_requires_cloudflare_config(self):
        with self.assertRaises(CommandError):
            Command()._clients()

    def test_new_cursor_starts_at_end_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "access.json"
            path.write_text("old\n")
            tailer = Command()._tailer(str(path), from_start=False)
            self.assertEqual(tailer.read_new_lines(), [])
