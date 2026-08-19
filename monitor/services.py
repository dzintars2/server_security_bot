from __future__ import annotations

import ipaddress
import secrets
from datetime import datetime, timedelta

from django.db import transaction
from django.utils import timezone

from .models import (
    Block,
    EnforcementAction,
    Incident,
    Strike,
    TelegramActionAudit,
    TrafficAggregate,
    WhitelistEntry,
)
from .whitelist import normalize_ip


TIER_DURATIONS = {
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
    "30d": timedelta(days=30),
    "permanent": None,
}
TIER_BY_STRIKE = ("24h", "7d", "30d", "permanent")
ACTIVE_STATUSES = ("shadow", "pending", "enforced", "removal_pending")


def tier_expiry(tier: str, now: datetime | None = None) -> datetime | None:
    now = now or timezone.now()
    duration = TIER_DURATIONS[tier]
    return None if duration is None else now + duration


def _whitelisted(ip: str) -> bool:
    return WhitelistEntry.objects.filter(ip_address=ip, active=True).exists()


@transaction.atomic
def create_block(ip: str, incident: Incident, reason: str, *, mode: str = "shadow", **_ignored) -> Block | None:
    """Persist a decision and queue external work; never call remote APIs here."""
    ip = normalize_ip(ip)
    incident = Incident.objects.select_for_update().get(pk=incident.pk)
    if _whitelisted(ip) or incident.strike_created:
        return None
    active = Block.objects.select_for_update().filter(ip_address=ip, status__in=ACTIVE_STATUSES).first()
    if active:
        return active
    if mode not in {"shadow", "enforce"}:
        raise ValueError(f"unsupported security mode: {mode}")

    tier = "24h"
    if mode == "enforce":
        strike, _ = Strike.objects.select_for_update().get_or_create(ip_address=ip)
        strike.count += 1
        strike.last_incident = incident
        strike.save(update_fields=["count", "last_incident", "updated_at"])
        tier = TIER_BY_STRIKE[min(strike.count - 1, len(TIER_BY_STRIKE) - 1)]

    block = Block.objects.create(
        ip_address=ip,
        tier=tier,
        status="shadow" if mode == "shadow" else "pending",
        reason_code=reason[:64],
        incident=incident,
        expires_at=tier_expiry(tier),
        action_token=secrets.token_urlsafe(32),
    )
    incident.strike_created = True
    incident.save(update_fields=["strike_created"])
    if mode == "shadow":
        EnforcementAction.objects.create(block=block, action="notify", response={"mode": "shadow"})
    else:
        EnforcementAction.objects.create(block=block, action="add")
    return block


@transaction.atomic
def _queue_removal(block: Block, target_status: str) -> bool:
    block = Block.objects.select_for_update().get(pk=block.pk)
    if block.status in {"expired", "revoked"}:
        return False
    if block.status == "shadow" or not block.cloudflare_item_id and not block.actions.filter(
        action="add", status__in=["pending", "submitted"]
    ).exists():
        block.status = target_status
        block.revoked_at = timezone.now() if target_status == "revoked" else block.revoked_at
        block.save(update_fields=["status", "revoked_at"])
        return True

    action = block.actions.filter(action="remove", status__in=["pending", "submitted"]).order_by("-created_at").first()
    response = {"item_id": block.cloudflare_item_id, "target_status": target_status}
    if action:
        action.response = {**action.response, **response}
        action.save(update_fields=["response"])
    else:
        EnforcementAction.objects.create(block=block, action="remove", response=response)
    block.status = "removal_pending"
    block.save(update_fields=["status"])
    return True


@transaction.atomic
def whitelist_ip(ip: str, label: str = "manual", **_ignored) -> WhitelistEntry:
    ip = normalize_ip(ip)
    entry, _ = WhitelistEntry.objects.update_or_create(
        ip_address=ip,
        defaults={"label": label, "source": "manual", "active": True},
    )
    blocks = list(Block.objects.select_for_update().filter(ip_address=ip, status__in=ACTIVE_STATUSES))
    for block in blocks:
        _queue_removal(block, "revoked")
    return entry


def unblock_by_token(token: str, **_ignored) -> Block | None:
    block = Block.objects.filter(action_token=token).first()
    if not block:
        return None
    whitelist_ip(block.ip_address, "Telegram unblock")
    return block


def expire_blocks(**_ignored) -> int:
    now = timezone.now()
    count = 0
    for block in Block.objects.filter(status__in=ACTIVE_STATUSES, expires_at__lte=now).iterator():
        if _queue_removal(block, "expired"):
            count += 1
    return count


def process_pending_actions(cloudflare=None, telegram=None, max_attempts: int = 3) -> int:
    """Perform queued I/O outside database transactions."""
    changed = 0
    for action in EnforcementAction.objects.filter(status="pending", attempts__lt=max_attempts).select_related("block"):
        block = action.block
        try:
            if action.action == "add":
                if _cancel_add_for_whitelist(action):
                    changed += 1
                    continue
                if not cloudflare:
                    continue
                operation_id = cloudflare.add_ip(block.ip_address, block.tier)
                action.status = "submitted"
                action.response = {"operation_id": operation_id}
            elif action.action == "remove":
                if not cloudflare:
                    continue
                item_id = action.response.get("item_id") or block.cloudflare_item_id
                if not item_id:
                    if block.actions.filter(action="add", status="submitted").exists():
                        continue
                    item = next(
                        (item for item in cloudflare.list_items() if _same_ip(item.get("ip", ""), block.ip_address)),
                        None,
                    )
                    item_id = item.get("id") if item else None
                if not item_id:
                    _complete_removal(action)
                    changed += 1
                    continue
                operation_id = cloudflare.remove_items([item_id])
                action.status = "submitted"
                action.response = {**action.response, "item_id": item_id, "operation_id": operation_id}
            elif action.action == "notify":
                if not telegram:
                    continue
                telegram.send_block(
                    block.ip_address,
                    block.tier,
                    block.reason_code,
                    block.action_token,
                    block.expires_at.isoformat() if block.expires_at else None,
                    mode=action.response.get("mode", "enforce"),
                )
                action.status = "completed"
                action.completed_at = timezone.now()
            else:
                action.status = "failed"
                action.response = {**action.response, "error": "unknown action"}
                action.completed_at = timezone.now()
            action.attempts += 1
            action.save(update_fields=["status", "attempts", "response", "completed_at"])
            changed += 1
        except Exception as exc:
            action.status = "failed"
            action.attempts += 1
            action.response = {**action.response, "error": str(exc)[:500]}
            action.completed_at = timezone.now()
            action.save(update_fields=["status", "attempts", "response", "completed_at"])
            if action.action == "add":
                Block.objects.filter(pk=block.pk, status="pending").update(status="failed")
    return changed


@transaction.atomic
def _cancel_add_for_whitelist(action: EnforcementAction) -> bool:
    action = EnforcementAction.objects.select_for_update().select_related("block").get(pk=action.pk)
    block = Block.objects.select_for_update().get(pk=action.block_id)
    if not _whitelisted(block.ip_address):
        return False
    action.status = "cancelled"
    action.completed_at = timezone.now()
    action.response = {**action.response, "reason": "whitelisted_before_enforcement"}
    action.save(update_fields=["status", "completed_at", "response"])
    block.status = "revoked"
    block.revoked_at = timezone.now()
    block.save(update_fields=["status", "revoked_at"])
    return True


def reconcile_enforcement(cloudflare=None) -> int:
    if not cloudflare:
        return 0
    changed = 0
    for action in EnforcementAction.objects.filter(status="submitted", action__in=["add", "remove"]).select_related("block"):
        operation_id = action.response.get("operation_id")
        if not operation_id:
            continue
        try:
            result = cloudflare.operation_status(operation_id)
        except Exception:
            continue
        state = result.get("status")
        if state == "failed":
            action.status = "failed"
            action.response = {**action.response, "error": result.get("error", "Cloudflare operation failed")}
            action.completed_at = timezone.now()
            action.save(update_fields=["status", "response", "completed_at"])
            if action.action == "add":
                Block.objects.filter(pk=action.block_id, status="pending").update(status="failed")
            changed += 1
            continue
        if state not in {"completed", "complete", "success"}:
            continue
        if action.action == "remove":
            _complete_removal(action)
            changed += 1
            continue

        block = action.block
        try:
            item = next((item for item in cloudflare.list_items() if _same_ip(item.get("ip", ""), block.ip_address)), None)
        except Exception:
            continue
        if not item:
            continue
        action.status = "completed"
        action.completed_at = timezone.now()
        action.save(update_fields=["status", "completed_at"])
        Block.objects.filter(pk=block.pk).update(cloudflare_item_id=item.get("id", ""))
        block.refresh_from_db()
        if _whitelisted(block.ip_address) or block.status == "removal_pending":
            _queue_removal(block, "revoked" if _whitelisted(block.ip_address) else "expired")
        else:
            block.status = "enforced"
            block.cloudflare_item_id = item.get("id", "")
            block.save(update_fields=["status", "cloudflare_item_id"])
            EnforcementAction.objects.get_or_create(
                block=block,
                action="notify",
                defaults={"response": {"mode": "enforce"}},
            )
        changed += 1
    return changed


@transaction.atomic
def _complete_removal(action: EnforcementAction) -> None:
    action = EnforcementAction.objects.select_for_update().select_related("block").get(pk=action.pk)
    target_status = action.response.get("target_status", "revoked")
    action.status = "completed"
    action.completed_at = timezone.now()
    action.save(update_fields=["status", "completed_at"])
    block = action.block
    block.status = target_status
    block.cloudflare_item_id = ""
    block.revoked_at = timezone.now() if target_status == "revoked" else block.revoked_at
    block.save(update_fields=["status", "cloudflare_item_id", "revoked_at"])


def retry_failed_enforcement(cloudflare=None, max_attempts: int = 3) -> int:
    """Requeue failed I/O; process_pending_actions performs the retry."""
    count = 0
    eligible = EnforcementAction.objects.filter(status="failed", attempts__lt=max_attempts).select_related("block")
    for action in eligible:
        block_status = action.block.status
        allowed = (
            (action.action == "add" and block_status == "failed")
            or (action.action == "remove" and block_status == "removal_pending")
            or (action.action == "notify" and block_status in {"shadow", "enforced"})
        )
        if not allowed:
            continue
        action.status = "pending"
        action.completed_at = None
        action.save(update_fields=["status", "completed_at"])
        if action.action == "add":
            Block.objects.filter(pk=action.block_id, status="failed").update(status="pending")
        count += 1
    return count


def revoke_whitelisted_blocks(cloudflare=None) -> int:
    whitelist = set(WhitelistEntry.objects.filter(active=True).values_list("ip_address", flat=True))
    if not whitelist:
        return 0
    changed = 0
    for block in Block.objects.filter(status__in=ACTIVE_STATUSES, ip_address__in=whitelist):
        if _queue_removal(block, "revoked"):
            changed += 1
    return changed


def purge_old_records(now: datetime | None = None) -> dict[str, int]:
    now = now or timezone.now()
    aggregate_count, _ = TrafficAggregate.objects.filter(window_start__lt=now - timedelta(days=30)).delete()
    telegram_count, _ = TelegramActionAudit.objects.filter(created_at__lt=now - timedelta(days=365)).delete()
    incident_count, _ = Incident.objects.filter(last_seen_at__lt=now - timedelta(days=365), block__isnull=True).delete()
    block_count, _ = Block.objects.filter(
        created_at__lt=now - timedelta(days=365), status__in=["expired", "revoked", "failed"]
    ).delete()
    return {
        "aggregates": aggregate_count,
        "telegram_audits": telegram_count,
        "incidents": incident_count,
        "blocks": block_count,
    }


def _same_ip(value: str, target: str) -> bool:
    try:
        return ipaddress.ip_interface(value).ip == ipaddress.ip_address(target)
    except ValueError:
        return False
