"""Verifying a centarisone access token. Contract: `spec/verify/access-token.md`."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from enum import StrEnum

from centarisone.core import (
    CachedJwks,
    HttpStatusError,
    IssuerMismatchError,
    JwkSet,
    UnknownKidError,
    header_kid,
)
from centarisone.core import parse_discovery as core_parse_discovery
from centarisone.core import verify_signature as core_verify_signature

from .claims import AccessClaims

# RFC 9068: a centarisone access token's JWT header `typ`.
ACCESS_TOKEN_TYP = "at+jwt"

# A JWKS cache's bounded TTL (CONSTRAINTS.md: "JWKS is cached with a bounded TTL"). 5 minutes
# matches centarisone's own documented client-side cache.
JWKS_CACHE_TTL_SECS = 300

# (status, body) for a GET request, injected so this stays testable offline.
HttpGet = Callable[[str], tuple[int, str]]


class RejectReason(StrEnum):
    SIGNATURE = "signature"
    WRONG_TYP = "wrong_typ"
    WRONG_ISSUER = "wrong_issuer"
    EXPIRED = "expired"
    # `aud` is the token's project id. A correctly-signed token issued for a different
    # project must not verify here — cross-project audience confusion.
    WRONG_AUDIENCE = "wrong_audience"
    # The signature verified and `typ` was right, but the claims don't deserialize as
    # `AccessClaims` at all (missing a required field).
    MALFORMED_CLAIMS = "malformed_claims"


class VerifyError(Exception):
    def __init__(self, reason: RejectReason) -> None:
        self.reason = reason
        super().__init__(f"token rejected: {reason.value}")


def verify_with_jwks(
    token: str,
    jwks: JwkSet,
    configured_issuer: str,
    expected_audience: str,
    now: int,
) -> AccessClaims:
    """The pure rule, independent of fetching: given a JWK Set that already contains the right
    key (or doesn't), does this token verify as a centarisone access token right now, for
    `expected_audience` (the consuming product's project id)?"""
    outcome = core_verify_signature(token, jwks)
    if not outcome.ok:
        raise VerifyError(RejectReason.SIGNATURE)

    if outcome.typ != ACCESS_TOKEN_TYP:
        raise VerifyError(RejectReason.WRONG_TYP)

    assert outcome.claims is not None
    try:
        access_claims = AccessClaims.from_dict(outcome.claims)
    except ValueError as e:
        raise VerifyError(RejectReason.MALFORMED_CLAIMS) from e

    if access_claims.iss != configured_issuer:
        raise VerifyError(RejectReason.WRONG_ISSUER)
    if access_claims.aud != expected_audience:
        raise VerifyError(RejectReason.WRONG_AUDIENCE)
    if access_claims.exp <= now:
        raise VerifyError(RejectReason.EXPIRED)

    return access_claims


def _check_status(url: str, status: int) -> None:
    if not (200 <= status < 300):
        raise HttpStatusError(url, status)


def _now_secs() -> int:
    return int(time.time())


class Verifier:
    """Verifies centarisone access tokens against a live issuer: discovery runs once at
    construction, and the JWKS is cached (bounded TTL, refreshed once on an unknown `kid`)."""

    def __init__(self, issuer_url: str, audience: str, http_get: HttpGet) -> None:
        issuer_url = issuer_url.rstrip("/")
        discovery_url = f"{issuer_url}/.well-known/openid-configuration"
        status, body = http_get(discovery_url)
        _check_status(discovery_url, status)
        discovery = core_parse_discovery(json.loads(body))

        # OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched
        # from, or a response from the wrong (or a compromised) server could redirect trust
        # elsewhere.
        if discovery.issuer.rstrip("/") != issuer_url:
            raise IssuerMismatchError(configured=issuer_url, discovered=discovery.issuer)

        jwks_uri = discovery.jwks_uri

        def fetch_jwks() -> JwkSet:
            s, b = http_get(jwks_uri)
            _check_status(jwks_uri, s)
            return JwkSet.from_dict(json.loads(b))

        self._issuer = discovery.issuer
        self._audience = audience
        self._cache = CachedJwks(JWKS_CACHE_TTL_SECS, fetch_jwks)

    def verify_access_token(self, token: str) -> AccessClaims:
        kid = header_kid(token)
        if kid is None:
            raise VerifyError(RejectReason.SIGNATURE)
        try:
            jwk = self._cache.find(kid)
        except UnknownKidError as e:
            raise VerifyError(RejectReason.SIGNATURE) from e
        one = JwkSet(keys=[jwk])
        return verify_with_jwks(token, one, self._issuer, self._audience, _now_secs())
