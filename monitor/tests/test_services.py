from datetime import datetime, timezone
from unittest import TestCase

from django.test import TestCase as DjangoTestCase

from monitor.models import Block, EnforcementAction, Incident, Strike, TrafficAggregate, WhitelistEntry
from monitor.services import (
    create_block,
    expire_blocks,
    process_pending_actions,
    purge_old_records,
    reconcile_enforcement,
    retry_failed_enforcement,
    revoke_whitelisted_blocks,
    tier_expiry,
    unblock_by_token,
)


class ServiceUnitTests(TestCase):
    def test_tier_expiry(self):
        now = datetime(2026, 8, 19, tzinfo=timezone.utc)
        self.assertEqual((tier_expiry("24h", now) - now).total_seconds(), 86400)
        self.assertIsNone(tier_expiry("permanent", now))


class BlockServiceTests(DjangoTestCase):
    def test_whitelist_prevents_block_creation(self):
        WhitelistEntry.objects.create(ip_address="8.8.8.8", label="office")
        incident = Incident.objects.create(ip_address="8.8.8.8", fingerprint="a")
        self.assertIsNone(create_block("8.8.8.8", incident, "probe", mode="enforce"))
        self.assertFalse(Block.objects.exists())

    def test_first_incident_creates_24h_shadow_block(self):
        incident = Incident.objects.create(ip_address="8.8.4.4", fingerprint="a")
        block = create_block("8.8.4.4", incident, "probe", mode="shadow")
        self.assertEqual(block.tier, "24h")
        self.assertEqual(block.status, "shadow")
        self.assertFalse(Strike.objects.exists())

    def test_telegram_unblock_revokes_and_whitelists(self):
        incident = Incident.objects.create(ip_address="1.1.1.1", fingerprint="a")
        block = create_block("1.1.1.1", incident, "probe")
        unblock_by_token(block.action_token)
        self.assertEqual(Block.objects.get(pk=block.pk).status, "revoked")
        self.assertTrue(WhitelistEntry.objects.get(ip_address="1.1.1.1").active)

    def test_expiry_marks_temporary_block_expired(self):
        incident = Incident.objects.create(ip_address="9.9.9.9", fingerprint="a")
        block = create_block("9.9.9.9", incident, "probe")
        Block.objects.filter(pk=block.pk).update(status="pending", expires_at=datetime.now(timezone.utc))
        self.assertEqual(expire_blocks(), 1)
        self.assertEqual(Block.objects.get(pk=block.pk).status, "expired")

    def test_reconciliation_marks_cloudflare_operation_enforced(self):
        class FakeCloudflare:
            def operation_status(self, operation_id):
                return {"status": "completed"}
            def list_items(self):
                return [{"id": "item-1", "ip": "8.8.4.4/32"}]
        incident = Incident.objects.create(ip_address="8.8.4.4", fingerprint="a")
        block = create_block("8.8.4.4", incident, "probe", mode="enforce")
        action = block.actions.get(action="add")
        action.status = "submitted"
        action.response = {"operation_id": "op-1"}
        action.save()
        self.assertEqual(reconcile_enforcement(FakeCloudflare()), 1)
        self.assertEqual(Block.objects.get(pk=block.pk).status, "enforced")
        self.assertEqual(Block.objects.get(pk=block.pk).cloudflare_item_id, "item-1")

    def test_manual_whitelist_revokes_existing_shadow_block(self):
        incident = Incident.objects.create(ip_address="4.4.4.4", fingerprint="a")
        block = create_block("4.4.4.4", incident, "probe")
        WhitelistEntry.objects.create(ip_address="4.4.4.4", source="manual")
        self.assertEqual(revoke_whitelisted_blocks(), 1)
        self.assertEqual(Block.objects.get(pk=block.pk).status, "revoked")

    def test_enforced_block_queues_external_work_without_calling_api(self):
        incident = Incident.objects.create(ip_address="8.8.4.4", fingerprint="queued")
        block = create_block("8.8.4.4", incident, "probe", mode="enforce")
        self.assertEqual(block.status, "pending")
        self.assertTrue(EnforcementAction.objects.filter(block=block, action="add", status="pending").exists())

    def test_pending_add_rechecks_whitelist_before_cloudflare(self):
        class FakeCloudflare:
            def add_ip(self, ip, tier):
                raise AssertionError("whitelisted IP must not reach Cloudflare")

        incident = Incident.objects.create(ip_address="8.8.4.4", fingerprint="late-whitelist")
        block = create_block("8.8.4.4", incident, "probe", mode="enforce")
        WhitelistEntry.objects.create(ip_address="8.8.4.4")
        process_pending_actions(FakeCloudflare())
        block.refresh_from_db()
        self.assertEqual(block.status, "revoked")
        self.assertEqual(block.actions.get(action="add").status, "cancelled")

    def test_failed_add_is_not_retried_after_block_revocation(self):
        incident = Incident.objects.create(ip_address="8.8.4.4", fingerprint="failed-revoked")
        block = create_block("8.8.4.4", incident, "probe", mode="enforce")
        action = block.actions.get(action="add")
        action.status = "failed"
        action.attempts = 1
        action.save()
        block.status = "revoked"
        block.save()
        self.assertEqual(retry_failed_enforcement(), 0)
        action.refresh_from_db()
        self.assertEqual(action.status, "failed")

    def test_expiry_queues_verified_removal(self):
        incident = Incident.objects.create(ip_address="9.9.9.9", fingerprint="remove")
        block = create_block("9.9.9.9", incident, "probe", mode="enforce")
        Block.objects.filter(pk=block.pk).update(status="enforced", cloudflare_item_id="item-1", expires_at=datetime.now(timezone.utc))
        expire_blocks()
        block.refresh_from_db()
        self.assertEqual(block.status, "removal_pending")
        self.assertTrue(block.actions.filter(action="remove", status="pending").exists())

    def test_removal_is_finalized_only_after_cloudflare_verification(self):
        class FakeCloudflare:
            def remove_items(self, item_ids):
                self.item_ids = item_ids
                return "remove-op"

            def operation_status(self, operation_id):
                return {"status": "completed"}

        incident = Incident.objects.create(ip_address="9.9.9.9", fingerprint="verify-remove")
        block = create_block("9.9.9.9", incident, "probe", mode="enforce")
        Block.objects.filter(pk=block.pk).update(
            status="enforced", cloudflare_item_id="item-1", expires_at=datetime.now(timezone.utc)
        )
        expire_blocks()
        cloudflare = FakeCloudflare()
        process_pending_actions(cloudflare)
        block.refresh_from_db()
        self.assertEqual(block.status, "removal_pending")
        self.assertEqual(cloudflare.item_ids, ["item-1"])
        reconcile_enforcement(cloudflare)
        block.refresh_from_db()
        self.assertEqual(block.status, "expired")
        self.assertEqual(block.cloudflare_item_id, "")

    def test_retention_removes_old_aggregates(self):
        aggregate = TrafficAggregate.objects.create(ip_address="8.8.8.8", window_start=datetime(2020, 1, 1, tzinfo=timezone.utc))
        purge_old_records(now=datetime(2026, 8, 19, tzinfo=timezone.utc))
        self.assertFalse(TrafficAggregate.objects.filter(pk=aggregate.pk).exists())
