"""Cloudflare Lists and zone WAF adapter.

All mutating list operations are asynchronous at Cloudflare; callers can persist
the returned operation ID and reconcile later.
"""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Callable

import requests


BASE_URL = "https://api.cloudflare.com/client/v4"


class CloudflareError(RuntimeError):
    pass


def block_expression(list_name: str) -> str:
    return f"(ip.src in ${list_name})"


class CloudflareClient:
    def __init__(self, account_id: str, zone_id: str, api_token: str, list_id: str, *, list_name: str = "", transport: Callable[..., dict[str, Any]] | None = None, sleep: Callable[[float], None] = time.sleep):
        self.account_id = account_id
        self.zone_id = zone_id
        self.api_token = api_token
        self.list_id = list_id
        self.list_name = list_name
        self.transport = transport
        self.sleep = sleep
        self.session = requests.Session()

    def _call(self, method: str, path: str, **kwargs: Any) -> dict[str, Any]:
        url = f"{BASE_URL}/{path.lstrip('/')}"
        headers = {"Authorization": f"Bearer {self.api_token}", "Content-Type": "application/json"}
        kwargs.setdefault("headers", headers)
        for attempt in range(3):
            if self.transport:
                payload = self.transport(method, url, **kwargs)
            else:
                response = self.session.request(method, url, timeout=15, **kwargs)
                if response.status_code == 429 and attempt < 2:
                    self.sleep(2 ** attempt)
                    continue
                response.raise_for_status()
                payload = response.json()
            if not payload.get("success", False):
                raise CloudflareError(str(payload.get("errors", payload)))
            return payload
        raise CloudflareError("Cloudflare request retry limit exceeded")

    def ensure_list(self, name: str) -> str:
        if not re.fullmatch(r"[a-z0-9_]{1,50}", name):
            raise CloudflareError("invalid Cloudflare list name")
        payload = self._call("GET", f"accounts/{self.account_id}/rules/lists")
        for item in payload.get("result", []):
            if item.get("name") == name:
                self.list_id = item["id"]
                self.list_name = name
                return self.list_id
        created = self._call("POST", f"accounts/{self.account_id}/rules/lists", json={"name": name, "description": "Server security bot blocks", "kind": "ip"})
        self.list_id = created["result"]["id"]
        self.list_name = name
        return self.list_id

    def ensure_zone_rule(self, description: str = "Server security bot blocked IPs") -> dict[str, Any]:
        if not self.list_name:
            raise CloudflareError("list_name required to configure WAF rule")
        expression = block_expression(self.list_name)
        path = f"zones/{self.zone_id}/rulesets/phases/http_request_firewall_custom/entrypoint"
        try:
            entry = self._call("GET", path)["result"]
            ruleset_id = entry["id"]
            if any(rule.get("expression") == expression and rule.get("action") == "block" for rule in entry.get("rules", [])):
                return entry
            return self._call("POST", f"zones/{self.zone_id}/rulesets/{ruleset_id}/rules", json={"description": description, "expression": expression, "action": "block"})["result"]
        except requests.HTTPError as exc:
            if getattr(exc.response, "status_code", None) != 404:
                raise
            return self._call("POST", f"zones/{self.zone_id}/rulesets", json={"name": description, "description": description, "kind": "root", "phase": "http_request_firewall_custom", "rules": [{"description": description, "expression": expression, "action": "block"}]})["result"]

    def add_ip(self, ip: str, tier: str) -> str:
        address = ipaddress.ip_address(ip)
        cidr = f"{address}/{address.max_prefixlen}"
        payload = self._call("POST", f"accounts/{self.account_id}/rules/lists/{self.list_id}/items", json=[{"ip": cidr, "comment": f"{tier} server security block"}])
        return str(payload["result"]["operation_id"])

    def remove_items(self, item_ids: list[str]) -> str:
        if not item_ids:
            return ""
        payload = self._call("DELETE", f"accounts/{self.account_id}/rules/lists/{self.list_id}/items", json={"items": [{"id": item_id} for item_id in item_ids]})
        return str(payload["result"]["operation_id"])

    def list_items(self) -> list[dict[str, Any]]:
        items: list[dict[str, Any]] = []
        cursor = None
        seen: set[str] = set()
        while True:
            params = {"cursor": cursor} if cursor else {}
            payload = self._call("GET", f"accounts/{self.account_id}/rules/lists/{self.list_id}/items", params=params)
            items.extend(payload.get("result", []))
            cursor = payload.get("result_info", {}).get("cursors", {}).get("after")
            if not cursor or cursor in seen:
                return items
            seen.add(cursor)

    def operation_status(self, operation_id: str) -> dict[str, Any]:
        return self._call("GET", f"accounts/{self.account_id}/rules/lists/bulk_operations/{operation_id}").get("result", {})
