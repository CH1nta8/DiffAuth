"""Scope and session loading. DiffAuth refuses to send a single request outside of scope."""
from __future__ import annotations

import ipaddress
import json
import socket
import urllib.parse
from dataclasses import dataclass
from typing import Any, Dict, List, Optional


class ScopeError(Exception):
    pass


@dataclass
class Scope:
    base_url: str
    allowed_hosts: List[str]
    sessions: Dict[str, Dict[str, Any]]
    max_requests_per_second: float = 2.0
    allow_private_ips: bool = False

    def host_allowed(self, url: str) -> bool:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
        return any(host == h.lower() or host.endswith("." + h.lower()) for h in self.allowed_hosts)


def _resolve_is_private(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = info[4][0]
        try:
            if ipaddress.ip_address(ip).is_private:
                return True
        except ValueError:
            continue
    return False


def load_scope(path: str) -> Scope:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            cfg = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"Cannot read scope file {path}: {exc}") from exc

    base_url = cfg.get("base_url")
    hosts = cfg.get("allowed_hosts")
    sessions = cfg.get("sessions")
    if not isinstance(base_url, str) or not base_url:
        raise ScopeError("Scope file needs a non-empty 'base_url'.")
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ScopeError("base_url must be a full http(s) URL.")
    if not isinstance(hosts, list) or not hosts or not all(isinstance(h, str) for h in hosts):
        raise ScopeError("Scope file needs a non-empty 'allowed_hosts' list of strings.")
    if not isinstance(sessions, dict) or len(sessions) < 2:
        raise ScopeError("Scope file needs a 'sessions' object with at least 2 named sessions.")
    for name, sess in sessions.items():
        if not isinstance(sess, dict) or not any(k in sess for k in ("headers", "cookies")):
            raise ScopeError(f"Session '{name}' needs a 'headers' and/or 'cookies' object.")

    scope = Scope(base_url=base_url.rstrip("/"), allowed_hosts=hosts, sessions=sessions,
                 max_requests_per_second=float(cfg.get("max_requests_per_second", 2.0)),
                 allow_private_ips=bool(cfg.get("allow_private_ips", False)))
    if not scope.host_allowed(scope.base_url):
        raise ScopeError("base_url's host is not inside allowed_hosts. Refusing to continue.")
    if not scope.allow_private_ips and not _is_loopback(parsed.hostname):
        if _resolve_is_private(parsed.hostname):
            raise ScopeError(
                f"{parsed.hostname} resolves to a private/internal IP address. If this is "
                "intentional (your own lab), set \"allow_private_ips\": true in the scope file.")
    return scope


def _is_loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def load_requests(path: str) -> List[Dict[str, Any]]:
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ScopeError(f"Cannot read requests file {path}: {exc}") from exc
    reqs = data.get("requests") if isinstance(data, dict) else data
    if not isinstance(reqs, list) or not reqs:
        raise ScopeError("Requests file needs a non-empty 'requests' list.")
    ids = set()
    for i, r in enumerate(reqs):
        if not isinstance(r, dict):
            raise ScopeError(f"requests[{i}] is not an object.")
        for key in ("id", "method", "path", "owner"):
            if not r.get(key):
                raise ScopeError(f"requests[{i}] is missing required field '{key}'.")
        if r["id"] in ids:
            raise ScopeError(f"Duplicate request id: {r['id']}")
        ids.add(r["id"])
        if not r["path"].startswith("/"):
            raise ScopeError(f"requests[{i}].path must start with '/' (relative to base_url): {r['path']!r}")
        if r["method"].upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD"):
            raise ScopeError(f"requests[{i}].method {r['method']!r} is not supported.")
    return reqs
