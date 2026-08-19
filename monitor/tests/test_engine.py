from django.test import TestCase

from monitor.models import Block, Incident, TrafficAggregate
from monitor.parsers import AccessEvent
from monitor.worker_core import SecurityEngine


class FakeLlm:
    def __init__(self):
        self.calls = 0
    def classify(self, payload):
        from monitor.llm import LlmDecision
        self.calls += 1
        return LlmDecision("monitor", 0.5, "unclear")


class EngineTests(TestCase):
    def test_high_confidence_probe_creates_shadow_block(self):
        engine = SecurityEngine(mode="shadow", llm=FakeLlm())
        events = [AccessEvent("8.8.8.8", "", "h", "GET", "/wp-login.php", 404, user_agent_class="cli") for _ in range(25)]
        block = engine.process("8.8.8.8", events)
        self.assertEqual(block.tier, "24h")
        self.assertEqual(block.status, "shadow")
        self.assertEqual(TrafficAggregate.objects.count(), 1)

    def test_whitelisted_ip_is_ignored(self):
        from monitor.models import WhitelistEntry
        WhitelistEntry.objects.create(ip_address="8.8.8.8", source="manual")
        engine = SecurityEngine(mode="shadow", llm=FakeLlm())
        events = [AccessEvent("8.8.8.8", "", "h", "GET", "/wp-login.php", 404) for _ in range(25)]
        self.assertIsNone(engine.process("8.8.8.8", events))

    def test_same_ambiguous_incident_calls_llm_once(self):
        llm = FakeLlm()
        engine = SecurityEngine(mode="shadow", llm=llm)
        events = [AccessEvent("8.8.8.8", "", "h", "POST", "/login", 200) for _ in range(20)]
        engine.process("8.8.8.8", events)
        engine.process("8.8.8.8", events)
        self.assertEqual(llm.calls, 1)

    def test_old_events_do_not_form_live_rate_burst(self):
        engine = SecurityEngine(mode="shadow", llm=FakeLlm())
        events = [AccessEvent("8.8.8.8", "2020-01-01T00:00:00Z", "h", "GET", "/missing", 404) for _ in range(300)]
        self.assertIsNone(engine.process("8.8.8.8", events))
