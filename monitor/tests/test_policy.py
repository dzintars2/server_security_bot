from unittest import TestCase

from monitor.parsers import AccessEvent
from monitor.policy import Decision, FeatureVector, classify, next_tier, summarize_events


class PolicyTests(TestCase):
    def test_score_bands(self):
        self.assertEqual(classify(39).decision, Decision.MONITOR)
        self.assertEqual(classify(40).decision, Decision.AMBIGUOUS)
        self.assertEqual(classify(70).decision, Decision.MALICIOUS)

    def test_exploit_probe_is_high_confidence(self):
        result = classify(5, exploit_probe=True)
        self.assertEqual(result.decision, Decision.MALICIOUS)
        self.assertGreaterEqual(result.confidence, 0.99)

    def test_tiers_escalate_and_cap(self):
        self.assertEqual(next_tier(None), "24h")
        self.assertEqual(next_tier("24h"), "7d")
        self.assertEqual(next_tier("7d"), "30d")
        self.assertEqual(next_tier("30d"), "permanent")
        self.assertEqual(next_tier("permanent"), "permanent")

    def test_llm_features_contain_no_ip_or_raw_data(self):
        vector = FeatureVector(
            request_count=40, window_seconds=60,
            methods={"GET": 40}, statuses={404: 40},
            path_categories=["exploit_probe"], error_categories=["none"],
            user_agent_class="cli", prior_strikes=1,
        )
        payload = vector.to_llm_payload()
        self.assertNotIn("8.8.8.8", str(payload))
        self.assertNotIn("?", str(payload))
        self.assertEqual(payload["v"], 1)

    def test_summarizer_detects_probe_and_rate_signals(self):
        events = [AccessEvent("8.8.8.8", "", "h", "GET", "/wp-login.php", 404, user_agent_class="cli") for _ in range(25)]
        summary = summarize_events(events)
        self.assertIn("exploit_probe", summary.path_categories)
        self.assertGreaterEqual(summary.score, 70)

    def test_auth_and_error_bursts_raise_ambiguous_score(self):
        auth = [AccessEvent("8.8.8.8", "", "h", "POST", "/login", 200) for _ in range(20)]
        self.assertGreaterEqual(summarize_events(auth, window_seconds=600).score, 40)
        errors = [AccessEvent("8.8.8.8", "", "h", "GET", "/", 500, error_categories=("server_error",)) for _ in range(5)]
        self.assertGreaterEqual(summarize_events(errors, window_seconds=600).score, 40)
