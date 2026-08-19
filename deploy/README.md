# Deployment

1. Create a dedicated `securitybot` Unix user. Grant read access to Apache logs and no application-write access.
2. Create separate MySQL schema/user for this project. Grant the whitelist-view account `SELECT` on the supplied view only.
3. Install project into `/opt/server-security-bot`, create `.venv`, install `requirements.txt`, copy `.env.example` to `/etc/server-security-bot.env`, and restrict it to `root:securitybot` mode `0640`.
4. Run `python manage.py migrate`, `python manage.py createsuperuser`, then start the two systemd units.
5. Keep Django bound to `127.0.0.1`; reach admin through SSH local forwarding to port `8010`.
6. Include `apache-security-log.conf` after configuring `mod_remoteip` with only Cloudflare network ranges. Confirm direct origin traffic remains blocked by the datacenter firewall.
7. Keep `SECURITY_MODE=shadow` for seven days. Review would-block Telegram alerts, then change to `enforce` and restart worker.

Cloudflare token needs list-edit and zone-WAF-edit permissions. Bot creates one named IP list and one zone custom rule. List item operations are asynchronous; worker reconciliation verifies completion before marking blocks enforced.

