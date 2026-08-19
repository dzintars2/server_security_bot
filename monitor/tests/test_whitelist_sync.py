from django.test import TestCase

from monitor.models import Block, Incident, WhitelistEntry
from monitor.services import create_block
from monitor.whitelist_sync import WhitelistViewSync, fetch_view_rows


class WhitelistSyncTests(TestCase):
    def test_valid_snapshot_reconciles_view_entries_and_revokes_block(self):
        incident = Incident.objects.create(ip_address="8.8.8.8", fingerprint="x")
        create_block("8.8.8.8", incident, "probe")
        WhitelistEntry.objects.create(ip_address="1.1.1.1", source="view", active=True)
        result = WhitelistViewSync().apply([("8.8.8.8", "office")])
        self.assertEqual(result, {"8.8.8.8"})
        self.assertTrue(WhitelistEntry.objects.get(ip_address="8.8.8.8").active)
        self.assertFalse(WhitelistEntry.objects.get(ip_address="1.1.1.1").active)
        self.assertEqual(Block.objects.get(ip_address="8.8.8.8").status, "revoked")

    def test_empty_snapshot_does_not_remove_existing_view_entries(self):
        WhitelistEntry.objects.create(ip_address="1.1.1.1", source="view", active=True)
        self.assertIsNone(WhitelistViewSync().apply([]))
        self.assertTrue(WhitelistEntry.objects.get(ip_address="1.1.1.1").active)

    def test_ip_only_rows_are_accepted(self):
        result = WhitelistViewSync().apply([("8.8.8.8", None)])
        self.assertEqual(result, {"8.8.8.8"})

    def test_fetch_falls_back_when_name_column_missing(self):
        class Cursor:
            def __init__(self):
                self.calls = []
            def execute(self, query):
                self.calls.append(query)
                if "name" in query:
                    raise RuntimeError("unknown column name")
            def fetchall(self):
                return [{"ip_address": "8.8.8.8"}]
        cursor = Cursor()
        self.assertEqual(fetch_view_rows(cursor, "good_ips_view"), [("8.8.8.8", None)])
