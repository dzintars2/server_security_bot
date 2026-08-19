# Server Security Bot

Django service that watches Apache access/error logs, scores web traffic, asks OpenRouter only for ambiguous compact feature vectors, blocks confirmed IPs through a dedicated Cloudflare IP list/WAF rule, and provides Telegram unblock + whitelist controls.

## Local checks

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
.venv/bin/python manage.py migrate
.venv/bin/python manage.py test
```

Run one safe pass against configured logs:

```bash
.venv/bin/python manage.py worker --once
```

Default mode is `shadow`; no Cloudflare block is created until `SECURITY_MODE=enforce`.

## Whitelist view

```sql
CREATE VIEW good_ips_view AS
SELECT ip_address, name FROM your_good_ip_source;
```

`ip_address` is required. `name` may be absent or `NULL`. Empty/error snapshots never remove existing view entries.

## Safety

- Manual and view whitelist always wins.
- Enforce mode refuses to start without Cloudflare credentials; non-SQLite deployments refuse to start without `DJANGO_SECRET_KEY`.
- Private/loopback/link-local/multicast client addresses are rejected.
- LLM receives compact counters/categories only; never request body, cookies, auth headers, query values, IP, or raw log text.
- LLM failures, quota exhaustion, parser failures, and Cloudflare failures fail closed to monitoring, not blocking.
- All incidents, LLM decisions, enforcement attempts, and Telegram actions remain auditable in MySQL.
