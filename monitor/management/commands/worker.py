from __future__ import annotations

import time
from dataclasses import replace
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from monitor.cloudflare import CloudflareClient
from monitor.llm import OpenRouterClient
from monitor.models import Block, BotSetting, LlmDecisionAudit, LogCursor, TelegramActionAudit
from monitor.parsers import AccessLogParser, ErrorLogParser, LogTailer
from monitor.services import (
    expire_blocks,
    process_pending_actions,
    purge_old_records,
    reconcile_enforcement,
    revoke_whitelisted_blocks,
    retry_failed_enforcement,
    unblock_by_token,
)
from monitor.telegram import TelegramClient
from monitor.whitelist_sync import WhitelistViewSync
from monitor.worker_core import SecurityEngine


class Command(BaseCommand):
    help = "Tail Apache logs and process security incidents"

    def add_arguments(self, parser):
        parser.add_argument("--once", action="store_true", help="process one pass and exit")
        parser.add_argument("--interval", type=float, default=10.0)
        parser.add_argument("--from-start", action="store_true", help="read existing log content when no cursor exists")

    def _clients(self):
        if settings.SECURITY_MODE == "enforce" and not (settings.CF_ACCOUNT_ID and settings.CF_ZONE_ID and settings.CF_API_TOKEN):
            raise CommandError("SECURITY_MODE=enforce requires Cloudflare account, zone, and API token")
        cloudflare = None
        if settings.CF_ACCOUNT_ID and settings.CF_ZONE_ID and settings.CF_API_TOKEN:
            stored = BotSetting.objects.filter(key="cloudflare_list_id").first()
            cloudflare = CloudflareClient(settings.CF_ACCOUNT_ID, settings.CF_ZONE_ID, settings.CF_API_TOKEN, stored.value.get("id", "") if stored else "", list_name=settings.CF_LIST_NAME)
            if not cloudflare.list_id:
                cloudflare.ensure_list(settings.CF_LIST_NAME)
                BotSetting.objects.update_or_create(key="cloudflare_list_id", defaults={"value": {"id": cloudflare.list_id}})
            cloudflare.ensure_zone_rule()
        telegram = None
        if settings.TELEGRAM_BOT_TOKEN and settings.TELEGRAM_ADMIN_CHAT_ID and settings.TELEGRAM_ADMIN_USER_ID:
            telegram = TelegramClient(settings.TELEGRAM_BOT_TOKEN, settings.TELEGRAM_ADMIN_CHAT_ID, settings.TELEGRAM_ADMIN_USER_ID)
        llm = OpenRouterClient(settings.OPENROUTER_API_KEY, settings.OPENROUTER_MODEL, daily_call_cap=settings.OPENROUTER_DAILY_CALL_CAP, daily_token_cap=settings.OPENROUTER_DAILY_TOKEN_CAP)
        today = timezone.localdate()
        from django.db.models import Sum
        audits = LlmDecisionAudit.objects.filter(created_at__date=today)
        llm.calls_today = audits.count()
        llm.tokens_today = (audits.aggregate(total=Sum("input_tokens"))['total'] or 0) + (audits.aggregate(total=Sum("output_tokens"))['total'] or 0)
        return cloudflare, telegram, llm

    def _tailer(self, path: str, *, from_start: bool = False) -> LogTailer:
        cursor = LogCursor.objects.filter(path=path).first()
        if cursor:
            return LogTailer(path, offset=cursor.offset, inode=cursor.inode)
        if not from_start:
            try:
                stat = Path(path).stat()
                return LogTailer(path, offset=stat.st_size, inode=stat.st_ino)
            except FileNotFoundError:
                pass
        return LogTailer(path)

    def _save_cursor(self, path: str, tailer: LogTailer) -> None:
        LogCursor.objects.update_or_create(path=path, defaults={"inode": tailer.inode or 0, "offset": tailer.offset})

    def _run_once(self, access_tailer: LogTailer, error_tailer: LogTailer, engine: SecurityEngine, telegram: TelegramClient | None, cloudflare) -> None:
        BotSetting.objects.update_or_create(key="worker_heartbeat", defaults={"value": {"last_seen": timezone.now().isoformat()}})
        emergency = BotSetting.objects.filter(key="emergency_disable").first()
        engine.mode = "shadow" if emergency and emergency.value.get("enabled") else settings.SECURITY_MODE
        if settings.WHITELIST_VIEW_DSN:
            try:
                WhitelistViewSync(cloudflare=cloudflare).fetch_and_apply(settings.WHITELIST_VIEW_DSN, settings.WHITELIST_VIEW_NAME)
            except Exception:
                pass
        access_events = []
        parser = AccessLogParser()
        for line in access_tailer.read_new_lines():
            try:
                access_events.append(parser.parse(line))
            except ValueError:
                continue
        errors_by_ip: dict[str, list[str]] = {}
        error_parser = ErrorLogParser()
        for line in error_tailer.read_new_lines():
            parsed = error_parser.parse(line)
            if parsed:
                errors_by_ip.setdefault(parsed[0], []).append(parsed[1])
        grouped: dict[str, list] = {}
        for event in access_events:
            categories = tuple(dict.fromkeys((*event.error_categories, *errors_by_ip.get(event.ip, []))))
            grouped.setdefault(event.ip, []).append(replace(event, error_categories=categories))
        for ip, events in grouped.items():
            engine.process(ip, events)
        self._save_cursor(settings.SECURITY_LOG_PATH, access_tailer)
        self._save_cursor(settings.SECURITY_ERROR_LOG_PATH, error_tailer)
        retry_failed_enforcement()
        revoke_whitelisted_blocks()
        expire_blocks()
        process_pending_actions(cloudflare, telegram)
        reconcile_enforcement(cloudflare)
        process_pending_actions(cloudflare, telegram)
        self._purge_retention()
        self._capacity_alert(cloudflare, telegram)
        if telegram:
            self._poll_telegram(telegram, cloudflare)

    def _capacity_alert(self, cloudflare, telegram) -> None:
        if not cloudflare:
            return
        now = timezone.now()
        state = BotSetting.objects.filter(key="capacity_check").first()
        last = state.value.get("last") if state else None
        try:
            last_at = timezone.datetime.fromisoformat(last) if last else None
        except ValueError:
            last_at = None
        if last_at and (now - last_at).total_seconds() < 60:
            return
        try:
            count = len(cloudflare.list_items())
        except Exception:
            return
        value = {"last": now.isoformat(), "count": count}
        last_alert = state.value.get("last_alert") if state else None
        try:
            last_alert_at = timezone.datetime.fromisoformat(last_alert) if last_alert else None
        except ValueError:
            last_alert_at = None
        should_alert = count >= 8000 and (not last_alert_at or (now - last_alert_at).total_seconds() >= 3600)
        if should_alert and telegram:
            telegram.send_alert(f"Warning: Cloudflare security bot list at {count} items (80% of 10,000 quota).")
            value["last_alert"] = now.isoformat()
        BotSetting.objects.update_or_create(key="capacity_check", defaults={"value": value})

    def _poll_telegram(self, telegram: TelegramClient, cloudflare) -> None:
        offset_setting = BotSetting.objects.filter(key="telegram_offset").first()
        offset = int(offset_setting.value.get("offset", 0)) if offset_setting else None
        try:
            updates = telegram.get_updates(offset=offset, timeout=1)
        except Exception:
            return
        for update in updates:
            callback = update.get("callback_query")
            token = telegram.parse_callback(update)
            if token:
                callback_id = str(callback.get("id", "")) if callback else ""
                audit = TelegramActionAudit.objects.filter(callback_id=callback_id).first() if callback_id else None
                block = None if audit else unblock_by_token(token)
                if callback_id and not audit:
                    block_for_audit = Block.objects.filter(action_token=token).first()
                    TelegramActionAudit.objects.create(
                        callback_id=callback_id,
                        block=block_for_audit,
                        user_id=str(callback.get("from", {}).get("id", "")) if callback else "",
                        chat_id=str(callback.get("message", {}).get("chat", {}).get("id", "")) if callback else "",
                        action="unblock_whitelist",
                        result="ok" if block else "missing",
                    )
                if callback:
                    telegram.answer_callback(callback.get("id", ""), "Unblocked and whitelisted" if block else "Action already handled")
            offset = max(offset or 0, int(update.get("update_id", 0)) + 1)
        if offset is not None:
            BotSetting.objects.update_or_create(key="telegram_offset", defaults={"value": {"offset": offset}})

    def _purge_retention(self) -> None:
        now = timezone.now()
        state = BotSetting.objects.filter(key="retention_purge").first()
        last = state.value.get("last") if state else None
        try:
            last_at = timezone.datetime.fromisoformat(last) if last else None
        except (TypeError, ValueError):
            last_at = None
        if last_at and (now - last_at).total_seconds() < 86400:
            return
        purge_old_records(now)
        BotSetting.objects.update_or_create(key="retention_purge", defaults={"value": {"last": now.isoformat()}})

    def handle(self, *args, **options):
        cloudflare, telegram, llm = self._clients()
        engine = SecurityEngine(mode=settings.SECURITY_MODE, llm=llm, cloudflare=cloudflare, telegram=telegram)
        access_tailer = self._tailer(settings.SECURITY_LOG_PATH, from_start=options["from_start"])
        error_tailer = self._tailer(settings.SECURITY_ERROR_LOG_PATH, from_start=options["from_start"])
        while True:
            self._run_once(access_tailer, error_tailer, engine, telegram, cloudflare)
            if options["once"]:
                return
            time.sleep(max(1.0, options["interval"]))
