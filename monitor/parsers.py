"""Small, defensive parsers for Apache log records."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit


def public_ip(value: str) -> str:
    try:
        address = ipaddress.ip_address(str(value).strip())
    except ValueError as exc:
        raise ValueError("invalid IP address") from exc
    if address.is_private or address.is_loopback or address.is_unspecified or address.is_link_local or address.is_multicast:
        raise ValueError("non-public IP address")
    return address.compressed


def _ua_class(user_agent: str) -> str:
    ua = (user_agent or "").lower()
    if any(token in ua for token in ("curl", "wget", "python-requests", "httpie", "go-http-client")):
        return "cli"
    if any(token in ua for token in ("bot", "crawler", "spider", "scrapy")):
        return "bot"
    if not ua:
        return "empty"
    return "browser"


@dataclass(frozen=True)
class AccessEvent:
    ip: str
    timestamp: str
    host: str
    method: str
    path: str
    status: int
    bytes_sent: int = 0
    user_agent_class: str = "empty"
    duration_ms: int = 0
    error_categories: tuple[str, ...] = field(default_factory=tuple)


class AccessLogParser:
    def parse(self, line: str) -> AccessEvent:
        try:
            record = json.loads(line)
            ip = public_ip(record.get("client_ip", record.get("remote_addr", "")))
            path = urlsplit(str(record.get("path", record.get("request_uri", "/")))).path or "/"
            return AccessEvent(
                ip=ip,
                timestamp=str(record.get("time", record.get("timestamp", ""))),
                host=str(record.get("host", ""))[:255],
                method=str(record.get("method", "GET")).upper()[:16],
                path=path[:2048],
                status=int(record.get("status", 0)),
                bytes_sent=int(record.get("bytes", record.get("bytes_sent", 0)) or 0),
                user_agent_class=_ua_class(str(record.get("user_agent", ""))),
                duration_ms=int(record.get("duration_ms", (int(record.get("duration_us", 0) or 0) // 1000)) or 0),
            )
        except (TypeError, ValueError, json.JSONDecodeError, KeyError) as exc:
            raise ValueError("invalid access log record") from exc


class ErrorLogParser:
    _client = re.compile(r"\[client\s+([^\]]+)\]")

    def parse(self, line: str) -> tuple[str, str] | None:
        match = self._client.search(line)
        if not match:
            return None
        try:
            raw = match.group(1)
            try:
                ip = public_ip(raw)
            except ValueError:
                ip = public_ip(raw.rsplit(":", 1)[0])
        except ValueError:
            return None
        lowered = line.lower()
        category = "server_error"
        if "timeout" in lowered:
            category = "timeout"
        elif "client denied" in lowered or "forbidden" in lowered:
            category = "denied"
        return ip, category


class LogTailer:
    """Read appended lines and reset cursor when Apache rotates a file."""

    def __init__(self, path: str | os.PathLike[str], offset: int = 0, inode: int | None = None):
        self.path = Path(path)
        self.offset = offset
        self.inode = inode

    def read_new_lines(self) -> list[str]:
        try:
            stat = self.path.stat()
        except FileNotFoundError:
            return []
        if self.inode != stat.st_ino or stat.st_size < self.offset:
            self.inode, self.offset = stat.st_ino, 0
        lines: list[str] = []
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            handle.seek(self.offset)
            for line in handle:
                lines.append(line.rstrip("\r\n"))
            self.offset = handle.tell()
        self.inode = stat.st_ino
        return lines
