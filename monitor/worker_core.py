from __future__ import annotations

import hashlib
from datetime import datetime, timezone as datetime_timezone

from django.utils import timezone

from .models import Incident, LlmDecisionAudit, Strike, TrafficAggregate, WhitelistEntry
from .policy import Decision, classify, summarize_events
from .services import create_block


class SecurityEngine:
    def __init__(self, *, mode: str = "shadow", llm=None, cloudflare=None, telegram=None):
        self.mode = mode
        self.llm = llm
        self.cloudflare = cloudflare
        self.telegram = telegram
        self._history: dict[str, list[tuple[float, object]]] = {}

    def process(self, ip: str, events: list) -> object | None:
        if not events or WhitelistEntry.objects.filter(ip_address=ip, active=True).exists():
            return None
        prior_strikes = Strike.objects.filter(ip_address=ip).values_list("count", flat=True).first() or 0
        now_epoch = timezone.now().timestamp()
        for history_ip, entries in list(self._history.items()):
            live_entries = [(timestamp, event) for timestamp, event in entries if now_epoch - timestamp <= 600]
            if live_entries:
                self._history[history_ip] = live_entries
            else:
                self._history.pop(history_ip, None)
        live_events = [(timestamp, event) for event in events if (timestamp := self._event_timestamp(event, now_epoch)) >= now_epoch - 600]
        if not live_events:
            return None
        history = list(self._history.get(ip, []))
        history.extend(live_events)
        self._history[ip] = history
        summary = summarize_events([event for _, event in history], prior_strikes=prior_strikes, window_seconds=600)
        short_summary = summarize_events([event for _, event in live_events], prior_strikes=prior_strikes, window_seconds=60)
        window_start = timezone.now().replace(second=0, microsecond=0)
        aggregate, created_aggregate = TrafficAggregate.objects.get_or_create(
            ip_address=ip, window_start=window_start, window_seconds=60,
            defaults={
                "request_count": short_summary.request_count,
                "methods": short_summary.methods,
                "statuses": short_summary.statuses,
                "path_categories": short_summary.path_categories,
                "error_categories": short_summary.error_categories,
                "user_agent_class": short_summary.user_agent_class,
                "score": short_summary.score,
                "processed": True,
            },
        )
        if not created_aggregate:
            methods = {key: aggregate.methods.get(key, 0) + value for key, value in short_summary.methods.items()}
            methods.update({key: aggregate.methods[key] for key in aggregate.methods if key not in methods})
            statuses = {str(key): aggregate.statuses.get(str(key), aggregate.statuses.get(key, 0)) + value for key, value in short_summary.statuses.items()}
            statuses.update({str(key): aggregate.statuses[key] for key in aggregate.statuses if str(key) not in statuses})
            aggregate.request_count += short_summary.request_count
            aggregate.methods = methods
            aggregate.statuses = statuses
            aggregate.path_categories = list(dict.fromkeys([*aggregate.path_categories, *short_summary.path_categories]))
            aggregate.error_categories = list(dict.fromkeys([*aggregate.error_categories, *short_summary.error_categories]))
            aggregate.score = max(aggregate.score, short_summary.score)
            aggregate.processed = True
            aggregate.save(update_fields=["request_count", "methods", "statuses", "path_categories", "error_categories", "score", "processed"])
        rule_result = classify(summary.score, exploit_probe="exploit_probe" in summary.path_categories or "path_traversal" in summary.path_categories)
        result = rule_result
        llm_source = False
        called_llm = False
        bucket = int(now_epoch // 600)
        fingerprint = hashlib.sha256(f"{ip}:{bucket}:{rule_result.reason_code}".encode()).hexdigest()
        existing_incident = Incident.objects.filter(ip_address=ip, fingerprint=fingerprint).first()
        if rule_result.decision == Decision.AMBIGUOUS and existing_incident:
            result = type(rule_result)(Decision(existing_incident.decision), 0.0, existing_incident.reason_code)
            llm_source = True
        elif rule_result.decision == Decision.AMBIGUOUS and self.llm:
            llm_result = self.llm.classify(summary.to_llm_payload())
            llm_source = True
            called_llm = True
            if llm_result.decision == "block" and llm_result.confidence >= 0.90:
                result = type(rule_result)(Decision.MALICIOUS, llm_result.confidence, llm_result.reason_code)
            else:
                result = type(rule_result)(Decision.MONITOR, llm_result.confidence, llm_result.reason_code)
        incident, created = Incident.objects.get_or_create(
            ip_address=ip, fingerprint=fingerprint,
            defaults={"score": summary.score, "decision": result.decision.value, "reason_code": result.reason_code, "evidence": summary.to_llm_payload()},
        )
        if not created:
            Incident.objects.filter(pk=incident.pk).update(last_seen_at=timezone.now(), score=summary.score, decision=result.decision.value, reason_code=result.reason_code, evidence=summary.to_llm_payload())
        if called_llm:
            LlmDecisionAudit.objects.create(
                incident=incident,
                model=getattr(self.llm, "model", "configured")[:128],
                payload=summary.to_llm_payload(),
                response={"decision": getattr(llm_result, "decision", "monitor"), "confidence": getattr(llm_result, "confidence", 0), "reason_code": getattr(llm_result, "reason_code", "unknown")},
                input_tokens=getattr(self.llm, "last_usage", {}).get("prompt_tokens", 0),
                output_tokens=getattr(self.llm, "last_usage", {}).get("completion_tokens", 0),
            )
        # LLM may create only first-tier block. Deterministic rules own escalation.
        if result.decision == Decision.MALICIOUS and (not llm_source or prior_strikes == 0):
            return create_block(ip, incident, result.reason_code, mode=self.mode)
        return None

    @staticmethod
    def _event_timestamp(event, fallback: float) -> float:
        raw = getattr(event, "timestamp", "")
        if not raw:
            return fallback
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=datetime_timezone.utc)
            return min(parsed.timestamp(), fallback + 60)
        except (TypeError, ValueError):
            return fallback
