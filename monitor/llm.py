from __future__ import annotations

import json
from datetime import date
from dataclasses import dataclass
from typing import Any

import requests


@dataclass(frozen=True)
class LlmDecision:
    decision: str
    confidence: float
    reason_code: str


def parse_decision(raw: str, minimum_confidence: float = 0.90) -> LlmDecision:
    try:
        value = json.loads(raw)
        decision = value.get("decision")
        confidence = float(value.get("confidence", 0))
        reason = str(value.get("reason_code", "invalid"))[:64]
        if decision not in {"block", "monitor"} or not 0 <= confidence <= 1:
            raise ValueError
        if decision == "block" and confidence < minimum_confidence:
            return LlmDecision("monitor", confidence, "low_confidence")
        return LlmDecision(decision, confidence, reason)
    except (ValueError, TypeError, json.JSONDecodeError, AttributeError):
        return LlmDecision("monitor", 0.0, "invalid_response")


ALLOWED_FEATURES = {"v", "n", "w", "m", "s", "p", "e", "u", "k", "q"}


def redact_features(features: dict[str, Any]) -> dict[str, Any]:
    return {key: features[key] for key in ALLOWED_FEATURES if key in features}


class OpenRouterClient:
    endpoint = "https://openrouter.ai/api/v1/chat/completions"

    def __init__(self, api_key: str, model: str, *, daily_call_cap: int = 100, daily_token_cap: int = 25000, transport: Any = None):
        self.api_key = api_key
        self.model = model
        self.daily_call_cap = daily_call_cap
        self.daily_token_cap = daily_token_cap
        self.transport = transport
        self.session = requests.Session()
        self._day = date.today()
        self.calls_today = 0
        self.tokens_today = 0
        self.last_usage = {"prompt_tokens": 0, "completion_tokens": 0}

    def _reset_if_needed(self) -> None:
        if date.today() != self._day:
            self._day = date.today()
            self.calls_today = 0
            self.tokens_today = 0

    def classify(self, features: dict[str, Any]) -> LlmDecision:
        self._reset_if_needed()
        if not self.api_key or not self.model or self.calls_today >= self.daily_call_cap or self.tokens_today >= self.daily_token_cap:
            return LlmDecision("monitor", 0.0, "llm_budget_or_config")
        safe = redact_features(features)
        body = {
            "model": self.model,
            "temperature": 0,
            "max_tokens": 64,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": "Classify compact security features. Return JSON only: decision block|monitor, confidence 0..1, reason_code. Block only clear malicious behavior."},
                {"role": "user", "content": json.dumps(safe, separators=(",", ":"), sort_keys=True)},
            ],
        }
        self.calls_today += 1
        try:
            if self.transport:
                response = self.transport("POST", self.endpoint, headers={"Authorization": f"Bearer {self.api_key}"}, json=body, timeout=15)
            else:
                response = self.session.post(self.endpoint, headers={"Authorization": f"Bearer {self.api_key}"}, json=body, timeout=15)
                response.raise_for_status()
                response = response.json()
            usage = response.get("usage", {})
            self.last_usage = {"prompt_tokens": int(usage.get("prompt_tokens", 0) or 0), "completion_tokens": int(usage.get("completion_tokens", 0) or 0)}
            self.tokens_today += self.last_usage["prompt_tokens"] + self.last_usage["completion_tokens"]
            content = response["choices"][0]["message"]["content"]
            return parse_decision(content)
        except (OSError, KeyError, IndexError, TypeError, ValueError, requests.RequestException):
            return LlmDecision("monitor", 0.0, "llm_error")
