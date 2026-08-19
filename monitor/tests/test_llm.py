from unittest import TestCase

from monitor.llm import OpenRouterClient, parse_decision, redact_features


class LlmTests(TestCase):
    def test_strict_decision_schema(self):
        decision = parse_decision('{"decision":"block","confidence":0.97,"reason_code":"probe"}')
        self.assertEqual(decision.decision, "block")
        self.assertEqual(decision.confidence, 0.97)

    def test_invalid_or_low_confidence_becomes_monitor(self):
        self.assertEqual(parse_decision("garbage").decision, "monitor")
        self.assertEqual(parse_decision('{"decision":"block","confidence":0.8}').decision, "monitor")

    def test_redaction_keeps_only_allowlisted_fields(self):
        result = redact_features({"n": 4, "cookie": "secret", "query": "token=abc"})
        self.assertEqual(result, {"n": 4})

    def test_redaction_keeps_rule_score(self):
        self.assertEqual(redact_features({"q": 55}), {"q": 55})

    def test_client_sends_compact_redacted_json_and_parses_response(self):
        calls = []

        def transport(method, url, **kwargs):
            calls.append(kwargs)
            return {"choices": [{"message": {"content": '{"decision":"block","confidence":0.95,"reason_code":"probe"}'}}], "usage": {"prompt_tokens": 10, "completion_tokens": 5}}

        client = OpenRouterClient("key", "model", transport=transport)
        decision = client.classify({"n": 10, "ip": "8.8.8.8", "query": "secret"})
        self.assertEqual(decision.decision, "block")
        body = calls[0]["json"]
        self.assertNotIn("8.8.8.8", str(body))
        self.assertNotIn("secret", str(body))

    def test_failed_requests_still_consume_daily_call_budget(self):
        def transport(*args, **kwargs):
            raise OSError("timeout")

        client = OpenRouterClient("key", "model", daily_call_cap=1, transport=transport)
        self.assertEqual(client.classify({"n": 1}).reason_code, "llm_error")
        self.assertEqual(client.calls_today, 1)
        self.assertEqual(client.classify({"n": 1}).reason_code, "llm_budget_or_config")
