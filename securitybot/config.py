from django.core.exceptions import ImproperlyConfigured


def resolve_secret_key(value: str, database_engine: str) -> str:
    if value:
        return value
    if database_engine != "django.db.backends.sqlite3":
        raise ImproperlyConfigured("DJANGO_SECRET_KEY is required outside local SQLite development")
    return "local-development-only-do-not-deploy-7f3c1a9e5b2d8c4a6f0e"
