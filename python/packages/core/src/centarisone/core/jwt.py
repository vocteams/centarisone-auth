"""The pure, network-free half of token checking: does a compact JWT's signature verify under
RS256 against a JWK Set? Contract: `spec/core/jwt-verify.md`. No claim (`exp`, `iss`, `typ`,
...) is checked here — that's a caller's business rule (see `centarisone.verify`,
`centarisone.pkce`).

Dependency note: uses PyJWT (`pyjwt[crypto]`, which pulls in `cryptography`) for header
decoding and RS256 signature verification, with `algorithms` pinned explicitly to `["RS256"]`
on every `jwt.decode` call — this is the algorithm-confusion guard the spec calls out; `none`
and HS256 are never accepted.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

import jwt as pyjwt
from cryptography.hazmat.primitives.asymmetric import rsa

from .jwks import Jwk, JwkSet

_SUPPORTED_ALG = "RS256"


@dataclass(frozen=True)
class JwtOutcome:
    """The result of checking one token's signature. Deliberately not an exception: every
    outcome here is an ordinary verification result a caller must branch on, not an
    exceptional failure (I/O, parse-of-a-document-we-trust) like the errors in
    `centarisone.core.errors`."""

    outcome: str  # "ok" | "unknown_kid" | "unsupported_alg" | "bad_signature" | "malformed"
    kid: str | None = None
    # The header's `typ`, if present (e.g. "at+jwt" for a centarisone access token, "JWT" for
    # an ID token) — a caller distinguishing token types needs this, and it lives in the
    # header, not the claims.
    typ: str | None = None
    claims: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.outcome == "ok"


def header_kid(token: str) -> str | None:
    """Reads the `kid` out of a token's header without checking anything else. A caller uses
    this to decide which key to fetch (e.g. through `CachedJwks.find`) before calling
    `verify_signature` with a set containing just that key."""
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.exceptions.PyJWTError:
        return None
    kid = header.get("kid")
    return kid if isinstance(kid, str) else None


def _b64url_to_int(value: str) -> int:
    padded = value + "=" * (-len(value) % 4)
    return int.from_bytes(base64.urlsafe_b64decode(padded), "big")


def _rsa_public_key(jwk: Jwk) -> rsa.RSAPublicKey:
    n = _b64url_to_int(jwk.n)
    e = _b64url_to_int(jwk.e)
    return rsa.RSAPublicNumbers(e, n).public_key()


def verify_signature(token: str, jwks: JwkSet) -> JwtOutcome:
    try:
        header = pyjwt.get_unverified_header(token)
    except pyjwt.exceptions.PyJWTError:
        return JwtOutcome(outcome="malformed")

    if header.get("alg") != _SUPPORTED_ALG:
        return JwtOutcome(outcome="unsupported_alg")

    typ = header.get("typ")
    kid = header.get("kid")
    if not isinstance(kid, str):
        return JwtOutcome(outcome="unknown_kid")

    jwk = jwks.find(kid)
    if jwk is None:
        return JwtOutcome(outcome="unknown_kid")

    try:
        public_key = _rsa_public_key(jwk)
    except (ValueError, TypeError):
        return JwtOutcome(outcome="malformed")

    try:
        claims = pyjwt.decode(
            token,
            key=public_key,
            algorithms=[_SUPPORTED_ALG],
            options={
                "verify_exp": False,
                "verify_nbf": False,
                "verify_iat": False,
                "verify_aud": False,
                "require": [],
            },
        )
    except pyjwt.exceptions.InvalidSignatureError:
        return JwtOutcome(outcome="bad_signature")
    except pyjwt.exceptions.PyJWTError:
        return JwtOutcome(outcome="malformed")

    return JwtOutcome(outcome="ok", kid=kid, typ=typ, claims=claims)
