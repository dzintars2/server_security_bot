from unittest import TestCase

from monitor.telegram import TelegramClient


class TelegramTests(TestCase):
    def test_block_message_contains_opaque_callback(self):
        calls = []

        def transport(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return {"ok": True, "result": {"message_id": 1}}

        client = TelegramClient("token", "chat-1", "user-1", transport=transport)
        client.send_block("8.8.8.8", "24h", "probe", "token-opaque", "2026-08-20T10:00Z")
        body = calls[0][2]["json"]
        self.assertEqual(body["chat_id"], "chat-1")
        self.assertEqual(body["reply_markup"]["inline_keyboard"][0][0]["callback_data"], "unblock:token-opaque")

    def test_shadow_message_says_would_block(self):
        calls = []
        client = TelegramClient("token", "chat-1", "user-1", transport=lambda method, url, **kwargs: calls.append(kwargs) or {"ok": True, "result": {}})
        client.send_block("8.8.8.8", "24h", "probe", "token", None, mode="shadow")
        self.assertIn("Would block", calls[0]["json"]["text"])

    def test_callback_rejects_wrong_chat_or_user(self):
        client = TelegramClient("token", "chat-1", "user-1", transport=lambda *args, **kwargs: {"ok": True})
        self.assertIsNone(client.parse_callback({"message": {"chat": {"id": "other"}, "from": {"id": "user-1"}}, "data": "unblock:x"}))
        self.assertIsNone(client.parse_callback({"message": {"chat": {"id": "chat-1"}, "from": {"id": "other"}}, "data": "unblock:x"}))
        self.assertEqual(client.parse_callback({"message": {"chat": {"id": "chat-1"}, "from": {"id": "user-1"}}, "data": "unblock:x"}), "x")
