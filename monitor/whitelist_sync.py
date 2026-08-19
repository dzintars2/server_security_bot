from __future__ import annotations

from urllib.parse import urlparse
import re

from django.db import transaction
from django.utils import timezone

from .models import WhitelistEntry, WhitelistSyncState
from .services import whitelist_ip
from .whitelist import normalize_ip


def fetch_view_rows(cursor, view_name: str) -> list[tuple[str, str | None]]:
    try:
        cursor.execute(f"SELECT ip_address, name FROM `{view_name}`")
    except Exception:
        cursor.execute(f"SELECT ip_address FROM `{view_name}`")
    return [(row["ip_address"], row.get("name")) for row in cursor.fetchall()]


class WhitelistViewSync:
    def __init__(self, *, cloudflare=None):
        self.cloudflare = cloudflare

    @transaction.atomic
    def apply(self, rows: list[tuple[str, str | None]]) -> set[str] | None:
        if not rows:
            state, _ = WhitelistSyncState.objects.get_or_create(key="good_ip_view")
            state.last_error = "empty snapshot retained"
            state.save(update_fields=["last_error"])
            return None
        try:
            normalized = {normalize_ip(ip): (label or "")[:255] for ip, label in rows}
        except (TypeError, ValueError):
            state, _ = WhitelistSyncState.objects.get_or_create(key="good_ip_view")
            state.last_error = "invalid IP in snapshot"
            state.save(update_fields=["last_error"])
            return None
        for ip, label in normalized.items():
            existing = WhitelistEntry.objects.filter(ip_address=ip).first()
            if existing and existing.source == "manual":
                continue
            whitelist_ip(ip, label or "MySQL good IP", cloudflare=self.cloudflare)
            WhitelistEntry.objects.filter(ip_address=ip).update(source="view", label=label or "MySQL good IP", active=True)
        WhitelistEntry.objects.filter(source="view", active=True).exclude(ip_address__in=normalized).update(active=False)
        state, _ = WhitelistSyncState.objects.get_or_create(key="good_ip_view")
        state.last_success_at = timezone.now()
        state.last_row_count = len(normalized)
        state.last_error = ""
        state.save(update_fields=["last_success_at", "last_row_count", "last_error"])
        return set(normalized)

    def fetch_and_apply(self, dsn: str, view_name: str) -> set[str] | None:
        if not dsn:
            return None
        if not re.fullmatch(r"[A-Za-z0-9_]+", view_name):
            raise ValueError("invalid whitelist view name")
        import pymysql
        parsed = urlparse(dsn)
        try:
            connection = pymysql.connect(host=parsed.hostname, port=parsed.port or 3306, user=parsed.username, password=parsed.password, database=parsed.path.lstrip("/"), read_timeout=10, connect_timeout=10, cursorclass=pymysql.cursors.DictCursor)
            try:
                with connection.cursor() as cursor:
                    rows = fetch_view_rows(cursor, view_name)
            finally:
                connection.close()
        except Exception as exc:
            state, _ = WhitelistSyncState.objects.get_or_create(key="good_ip_view")
            state.last_error = str(exc)[:500]
            state.save(update_fields=["last_error"])
            return None
        return self.apply(rows)
