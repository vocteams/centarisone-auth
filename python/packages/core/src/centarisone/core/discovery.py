"""Parsing a centarisone OIDC discovery document. Contract: `spec/core/discovery.md`."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .errors import DiscoveryError

_REQUIRED_FIELDS = ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri")


@dataclass(frozen=True)
class Discovery:
    """The fields a client needs out of `/.well-known/openid-configuration`. Unknown fields in
    the source document are ignored."""

    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    # Never hardcoded by a caller (e.g. as `/oauth/v2/keys`) — always read from here, since
    # centarisone may move it.
    jwks_uri: str


def parse_discovery(document: dict[str, Any]) -> Discovery:
    """Parses a discovery document. Fails if `document` is not a dict, or any of the four
    required fields is missing or not a string."""
    if not isinstance(document, dict):
        raise DiscoveryError(f"discovery document must be an object, got {type(document).__name__}")

    missing = [f for f in _REQUIRED_FIELDS if not isinstance(document.get(f), str)]
    if missing:
        raise DiscoveryError(f"discovery document missing required field(s): {missing}")

    return Discovery(
        issuer=document["issuer"],
        authorization_endpoint=document["authorization_endpoint"],
        token_endpoint=document["token_endpoint"],
        jwks_uri=document["jwks_uri"],
    )
