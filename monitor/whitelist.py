from __future__ import annotations

import ipaddress


def normalize_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc
    if address.is_private or address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
        raise ValueError("non-public IP address")
    return address.compressed


def merge_whitelists(manual: list[str], view_rows: list[tuple[str, str | None]]) -> set[str]:
    result = {normalize_ip(ip) for ip in manual}
    for ip, _label in view_rows:
        result.add(normalize_ip(ip))
    return result

