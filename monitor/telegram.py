from __future__ import annotations

from typing import Any, Callable

import requests


class TelegramError(RuntimeError):
    pass


class TelegramClient:
    def __init__(self, token: str, admin_chat_id: str, admin_user_id: str, *, transport: Callable[..., dict[str, Any]] | None = None):
        self.token = token
        self.admin_chat_id = str(admin_chat_id)
        self.admin_user_id = str(admin_user_id)
        self.transport = transport
        self.session = requests.Session()

    def _call(self, method: str, **payload: Any) -> dict[str, Any]:
        url = f"https://api.telegram.org/bot{self.token}/{method}"
        if self.transport:
            result = self.transport("POST", url, json=payload, timeout=20)
        else:
            response = self.session.post(url, json=payload, timeout=20)
            response.raise_for_status()
            result = response.json()
        if not result.get("ok"):
            raise TelegramError(str(result))
        return result.get("result", {})

    def send_block(self, ip: str, tier: str, reason: str, action_token: str, expires_at: str | None, *, mode: str = "enforce") -> dict[str, Any]:
        expiry = expires_at or "never"
        heading = "Would block" if mode == "shadow" else "Security block"
        text = f"{heading}\nIP: {ip}\nTier: {tier}\nReason: {reason}\nExpires: {expiry}"
        return self._call("sendMessage", chat_id=self.admin_chat_id, text=text, reply_markup={"inline_keyboard": [[{"text": "Unblock + Whitelist", "callback_data": f"unblock:{action_token}"}]]})

    def send_alert(self, text: str) -> dict[str, Any]:
        return self._call("sendMessage", chat_id=self.admin_chat_id, text=text)

    def answer_callback(self, callback_query_id: str, text: str) -> dict[str, Any]:
        return self._call("answerCallbackQuery", callback_query_id=callback_query_id, text=text, show_alert=False)

    def parse_callback(self, update: dict[str, Any]) -> str | None:
        callback = update.get("callback_query", update)
        message = callback.get("message", {})
        chat_id = str(message.get("chat", {}).get("id", ""))
        user_id = str(callback.get("from", {}).get("id", message.get("from", {}).get("id", "")))
        data = str(callback.get("data", update.get("data", "")))
        if chat_id != self.admin_chat_id or user_id != self.admin_user_id or not data.startswith("unblock:"):
            return None
        token = data.removeprefix("unblock:")
        return token or None

    def get_updates(self, offset: int | None = None, timeout: int = 30) -> list[dict[str, Any]]:
        result = self._call("getUpdates", offset=offset, timeout=timeout, allowed_updates=["callback_query"])
        return result if isinstance(result, list) else []
