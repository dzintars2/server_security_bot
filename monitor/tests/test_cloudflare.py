from unittest import TestCase

from monitor.cloudflare import CloudflareClient, block_expression


class CloudflareTests(TestCase):
    def test_block_expression_uses_named_ip_list(self):
        self.assertEqual(block_expression("server_security_bot_blocked_ips"), '(ip.src in $server_security_bot_blocked_ips)')

    def test_add_ip_uses_account_list_endpoint(self):
        calls = []

        def transport(method, url, **kwargs):
            calls.append((method, url, kwargs))
            return {"success": True, "result": {"operation_id": "op-1"}}

        client = CloudflareClient("acct", "zone", "token", "list-1", transport=transport)
        result = client.add_ip("8.8.8.8", "24h")
        self.assertEqual(result, "op-1")
        self.assertEqual(calls[0][0], "POST")
        self.assertIn("accounts/acct/rules/lists/list-1/items", calls[0][1])
        self.assertEqual(calls[0][2]["json"][0]["ip"], "8.8.8.8/32")

    def test_list_items_follows_cursor_pagination(self):
        def transport(method, url, **kwargs):
            after = kwargs.get("params", {}).get("cursor")
            if after == "next":
                return {"success": True, "result": [{"id": "2", "ip": "1.1.1.1/32"}], "result_info": {"cursors": {}}}
            return {"success": True, "result": [{"id": "1", "ip": "8.8.8.8/32"}], "result_info": {"cursors": {"after": "next"}}}
        client = CloudflareClient("acct", "zone", "token", "list-1", transport=transport)
        self.assertEqual([item["id"] for item in client.list_items()], ["1", "2"])
