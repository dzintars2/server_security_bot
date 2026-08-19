from __future__ import annotations

from datetime import timedelta
from django.db import models
from django.utils import timezone


class WhitelistEntry(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    label = models.CharField(max_length=255, blank=True)
    source = models.CharField(max_length=32, default="manual")
    active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"{self.ip_address} ({self.label})" if self.label else self.ip_address


class WhitelistSyncState(models.Model):
    key = models.CharField(max_length=64, unique=True, default="good_ip_view")
    last_success_at = models.DateTimeField(null=True, blank=True)
    last_row_count = models.PositiveIntegerField(default=0)
    last_error = models.TextField(blank=True)


class TrafficAggregate(models.Model):
    ip_address = models.GenericIPAddressField()
    window_start = models.DateTimeField()
    window_seconds = models.PositiveIntegerField(default=60)
    request_count = models.PositiveIntegerField(default=0)
    methods = models.JSONField(default=dict)
    statuses = models.JSONField(default=dict)
    path_categories = models.JSONField(default=list)
    error_categories = models.JSONField(default=list)
    user_agent_class = models.CharField(max_length=32, default="empty")
    score = models.PositiveIntegerField(default=0)
    processed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["ip_address", "window_start", "window_seconds"], name="unique_traffic_window")]
        indexes = [models.Index(fields=["ip_address", "window_start"]), models.Index(fields=["processed", "window_start"])]


class Incident(models.Model):
    ip_address = models.GenericIPAddressField()
    fingerprint = models.CharField(max_length=64)
    started_at = models.DateTimeField(default=timezone.now)
    last_seen_at = models.DateTimeField(default=timezone.now)
    score = models.PositiveIntegerField(default=0)
    decision = models.CharField(max_length=16, default="monitor")
    reason_code = models.CharField(max_length=64, default="")
    evidence = models.JSONField(default=dict)
    strike_created = models.BooleanField(default=False)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["ip_address", "fingerprint"], name="unique_incident_fingerprint")]
        indexes = [models.Index(fields=["ip_address", "last_seen_at"])]


class Strike(models.Model):
    ip_address = models.GenericIPAddressField(unique=True)
    count = models.PositiveIntegerField(default=0)
    last_incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL)
    updated_at = models.DateTimeField(auto_now=True)


class Block(models.Model):
    TIER_CHOICES = [("24h", "24 hours"), ("7d", "7 days"), ("30d", "30 days"), ("permanent", "Permanent")]
    STATUS_CHOICES = [
        ("shadow", "Shadow"),
        ("pending", "Pending"),
        ("enforced", "Enforced"),
        ("removal_pending", "Removal pending"),
        ("expired", "Expired"),
        ("revoked", "Revoked"),
        ("failed", "Failed"),
    ]
    ip_address = models.GenericIPAddressField()
    tier = models.CharField(max_length=16, choices=TIER_CHOICES)
    status = models.CharField(max_length=16, choices=STATUS_CHOICES, default="pending")
    reason_code = models.CharField(max_length=64)
    incident = models.ForeignKey(Incident, null=True, blank=True, on_delete=models.SET_NULL)
    starts_at = models.DateTimeField(default=timezone.now)
    expires_at = models.DateTimeField(null=True, blank=True)
    cloudflare_item_id = models.CharField(max_length=128, blank=True)
    action_token = models.CharField(max_length=96, unique=True)
    created_at = models.DateTimeField(auto_now_add=True)
    revoked_at = models.DateTimeField(null=True, blank=True)

    def is_active(self) -> bool:
        return self.status in {"shadow", "pending", "enforced", "removal_pending"} and (
            self.expires_at is None or self.expires_at > timezone.now()
        )


class EnforcementAction(models.Model):
    block = models.ForeignKey(Block, on_delete=models.CASCADE, related_name="actions")
    action = models.CharField(max_length=32)
    status = models.CharField(max_length=16, default="pending")
    attempts = models.PositiveIntegerField(default=0)
    response = models.JSONField(default=dict)
    created_at = models.DateTimeField(auto_now_add=True)
    completed_at = models.DateTimeField(null=True, blank=True)


class LlmDecisionAudit(models.Model):
    incident = models.ForeignKey(Incident, on_delete=models.CASCADE)
    model = models.CharField(max_length=128)
    payload = models.JSONField(default=dict)
    response = models.JSONField(default=dict)
    input_tokens = models.PositiveIntegerField(default=0)
    output_tokens = models.PositiveIntegerField(default=0)
    created_at = models.DateTimeField(auto_now_add=True)


class LogCursor(models.Model):
    # MySQL utf8mb4 permits at most 3072 bytes per index; 700 chars leaves margin.
    path = models.CharField(max_length=700, unique=True)
    inode = models.BigIntegerField(default=0)
    offset = models.BigIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)


class BotSetting(models.Model):
    key = models.CharField(max_length=128, unique=True)
    value = models.JSONField(default=dict)
    updated_at = models.DateTimeField(auto_now=True)


class TelegramActionAudit(models.Model):
    block = models.ForeignKey(Block, null=True, blank=True, on_delete=models.SET_NULL)
    callback_id = models.CharField(max_length=128, unique=True)
    user_id = models.CharField(max_length=128)
    chat_id = models.CharField(max_length=128)
    action = models.CharField(max_length=32)
    result = models.CharField(max_length=32)
    created_at = models.DateTimeField(auto_now_add=True)
