from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from collections import Counter
import re
from typing import Any

from .parsers import AccessEvent


class Decision(str, Enum):
    MONITOR = "monitor"
    AMBIGUOUS = "ambiguous"
    MALICIOUS = "malicious"


@dataclass(frozen=True)
class Classification:
    decision: Decision
    confidence: float
    reason_code: str


@dataclass(frozen=True)
class FeatureVector:
    request_count: int
    window_seconds: int
    methods: dict[str, int]
    statuses: dict[int, int]
    path_categories: list[str]
    error_categories: list[str]
    user_agent_class: str
    prior_strikes: int
    score: int = 0

    def to_llm_payload(self) -> dict[str, Any]:
        return {
            "v": 1,
            "n": int(self.request_count),
            "w": int(self.window_seconds),
            "m": {str(k): int(v) for k, v in self.methods.items()},
            "s": {str(k): int(v) for k, v in self.statuses.items()},
            "p": list(self.path_categories)[:8],
            "e": list(self.error_categories)[:8],
            "u": self.user_agent_class,
            "k": int(self.prior_strikes),
            "q": int(self.score),
        }


_PROBE = re.compile(r"(?:wp-login|wp-admin|xmlrpc|phpmyadmin|\.env|\.git|cgi-bin|/etc/passwd|owa/auth|actuator)", re.I)
_TRAVERSAL = re.compile(r"(?:\.\./|%2e%2e|%252e|/etc/passwd|/proc/self)", re.I)
_AUTH = re.compile(r"(?:login|signin|auth|admin|oauth|token)", re.I)


def summarize_events(events: list[AccessEvent], prior_strikes: int = 0, window_seconds: int = 60) -> FeatureVector:
    if not events:
        return FeatureVector(0, window_seconds, {}, {}, [], [], "empty", prior_strikes, 0)
    methods = Counter(event.method for event in events)
    statuses = Counter(event.status for event in events)
    path_categories: list[str] = []
    for event in events:
        if _TRAVERSAL.search(event.path):
            path_categories.append("path_traversal")
        elif _PROBE.search(event.path):
            path_categories.append("exploit_probe")
        elif _AUTH.search(event.path):
            path_categories.append("auth_or_admin")
        else:
            path_categories.append("normal")
    path_counts = Counter(path_categories)
    path_set = list(dict.fromkeys(path_categories))
    errors = sorted({category for event in events for category in event.error_categories}) or ["none"]
    ua = Counter(event.user_agent_class for event in events).most_common(1)[0][0]
    score = 0
    if "path_traversal" in path_set:
        score += 90
    elif "exploit_probe" in path_set:
        score += 80
    if len(events) >= max(20, window_seconds // 3):
        score += 30
    if path_counts["auth_or_admin"] >= 10:
        score += 40
    if sum(1 for event in events if event.error_categories) >= 5:
        score += 40
    if sum(statuses[status] for status in statuses if status >= 400) >= 10:
        score += 20
    if sum(statuses[status] for status in statuses if status >= 500) >= 5:
        score += 15
    return FeatureVector(len(events), window_seconds, dict(methods), dict(statuses), path_set, errors, ua, prior_strikes, min(score, 100))


def classify(score: int, exploit_probe: bool = False) -> Classification:
    if exploit_probe:
        return Classification(Decision.MALICIOUS, 0.99, "exploit_probe")
    if score >= 70:
        return Classification(Decision.MALICIOUS, 0.95, "rule_score_high")
    if score >= 40:
        return Classification(Decision.AMBIGUOUS, 0.50, "rule_score_ambiguous")
    return Classification(Decision.MONITOR, 0.10, "rule_score_low")


def next_tier(current: str | None) -> str:
    return {None: "24h", "24h": "7d", "7d": "30d", "30d": "permanent", "permanent": "permanent"}[current]
