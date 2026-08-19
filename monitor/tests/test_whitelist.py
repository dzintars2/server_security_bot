from unittest import TestCase

from monitor.whitelist import merge_whitelists, normalize_ip


class WhitelistTests(TestCase):
    def test_manual_and_view_sources_are_normalized_and_merged(self):
        result = merge_whitelists(["8.8.8.8", "2001:4860:4860::8888"], [("8.8.8.8", "office")])
        self.assertEqual(result, {"8.8.8.8", "2001:4860:4860::8888"})

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValueError):
            normalize_ip("10.0.0.1")
