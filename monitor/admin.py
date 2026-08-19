from django.contrib import admin

from .models import (
    Block, BotSetting, EnforcementAction, Incident, LlmDecisionAudit,
    LogCursor, Strike, TelegramActionAudit, TrafficAggregate,
    WhitelistEntry, WhitelistSyncState,
)


@admin.register(WhitelistEntry)
class WhitelistEntryAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "label", "source", "active", "updated_at")
    list_filter = ("source", "active")
    search_fields = ("ip_address", "label")


@admin.register(Block)
class BlockAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "tier", "status", "reason_code", "starts_at", "expires_at")
    list_filter = ("status", "tier")
    search_fields = ("ip_address", "reason_code")
    readonly_fields = ("action_token", "created_at", "starts_at")


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "decision", "score", "reason_code", "last_seen_at", "strike_created")
    list_filter = ("decision", "strike_created")
    search_fields = ("ip_address", "reason_code", "fingerprint")


@admin.register(Strike)
class StrikeAdmin(admin.ModelAdmin):
    list_display = ("ip_address", "count", "updated_at")
    search_fields = ("ip_address",)


for model in (WhitelistSyncState, TrafficAggregate, EnforcementAction, LlmDecisionAudit, LogCursor, BotSetting, TelegramActionAudit):
    admin.site.register(model)

