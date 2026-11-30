"""Loopback redirect URI matching, mirroring centarisone's own server-side rule so this client
never builds a request centarisone would then reject. Contract: `spec/pkce/redirect-uri.md`.
"""

from __future__ import annotations

import ipaddress
from urllib.parse import urlsplit, urlunsplit


def _is_loopback_host(hostname: str) -> bool:
    try:
        return ipaddress.ip_address(hostname).is_loopback
    except ValueError:
        return False


def _without_port(uri: str) -> str | None:
    """`uri` normalized with its port stripped, when it is `http` to a loopback IP literal
    with no fragment — `None` otherwise (not loopback, wrong scheme, or has a fragment)."""
    parts = urlsplit(uri)
    if parts.scheme != "http" or parts.fragment or parts.username or parts.password:
        return None
    hostname = parts.hostname
    if hostname is None or not _is_loopback_host(hostname):
        return None
    netloc = f"[{hostname}]" if ":" in hostname else hostname
    return urlunsplit((parts.scheme, netloc, parts.path, parts.query, ""))


def allows_redirect(registered: str, requested: str) -> bool:
    """`requested` is allowed against `registered` for a public client: identical, or both
    `http` to the same loopback IP literal differing only in port. The literal hostname
    `localhost` gets no such exception (RFC 8252 §8.3)."""
    if registered == requested:
        return True
    a, b = _without_port(registered), _without_port(requested)
    return a is not None and a == b


def is_literal_localhost(uri: str) -> bool:
    """`True` if `uri`'s host is the literal hostname `localhost` — may not resolve to
    loopback (RFC 8252 §8.3)."""
    hostname = urlsplit(uri).hostname
    return hostname is not None and hostname.lower() == "localhost"


def is_loopback_http_uri(uri: str) -> bool:
    """`True` only for a redirect URI this package's own authorize request may legitimately
    build: `http` to the literal loopback IP (`127.0.0.1` or `::1`), any port, no fragment —
    the allowlist a caller's own `redirect_uri` must satisfy before `begin_login` uses it.
    **Not** satisfied by the hostname `localhost` (use `is_literal_localhost` to explain that
    specific rejection) and **not** satisfied by any non-loopback host, including a fully
    remote one."""
    return _without_port(uri) is not None
