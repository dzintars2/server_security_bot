from unittest import TestCase

from django.core.exceptions import ImproperlyConfigured

from securitybot.config import resolve_secret_key


class SecurityConfigTests(TestCase):
    def test_production_database_requires_explicit_secret(self):
        with self.assertRaises(ImproperlyConfigured):
            resolve_secret_key("", "django.db.backends.mysql")

    def test_sqlite_development_has_non_production_fallback(self):
        self.assertTrue(resolve_secret_key("", "django.db.backends.sqlite3"))

    def test_explicit_secret_is_preserved(self):
        self.assertEqual(resolve_secret_key("secret", "django.db.backends.mysql"), "secret")
