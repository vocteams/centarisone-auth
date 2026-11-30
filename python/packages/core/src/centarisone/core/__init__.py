"""Shared plumbing for `centarisone.verify` and `centarisone.pkce`: OIDC discovery, JWKS
fetch/cache with refresh-on-unknown-`kid`, and JWT signature verification. Not meant to be
used directly by products.

Kept free of any hardcoded HTTP client: the pure parsing/crypto here is testable with fixture
JSON and no network. A caller supplies its own fetch callable.
"""

from .discovery import Discovery, parse_discovery
from .errors import (
    CoreError,
    DiscoveryError,
    HttpStatusError,
    IssuerMismatchError,
    JwksError,
    UnknownKidError,
)
from .jwks import CachedJwks, Jwk, JwkSet
from .jwt import JwtOutcome, header_kid, verify_signature

__all__ = [
    "CachedJwks",
    "CoreError",
    "Discovery",
    "DiscoveryError",
    "HttpStatusError",
    "IssuerMismatchError",
    "Jwk",
    "JwkSet",
    "JwksError",
    "JwtOutcome",
    "UnknownKidError",
    "header_kid",
    "parse_discovery",
    "verify_signature",
]
