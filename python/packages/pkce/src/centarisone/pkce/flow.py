"""The Authorization Code + PKCE state machine: `begin_login` mints an attempt,
`exchange_code` redeems it. Contract: `spec/pkce/pkce-flow.md`. Never logs a token, code,
`state`, or `code_verifier` — not even in `repr()`, which is why `LoginAttempt` and `TokenSet`
override it."""

from __future__ import annotations

import json
import secrets
from collections.abc import Callable
from urllib.parse import urlencode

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

from .challenge import code_challenge_s256, generate_code_verifier, generate_opaque_token
from .redirect import is_literal_localhost, is_loopback_http_uri

# A JWKS cache's bounded TTL — matches `centarisone.verify`'s token.py (centarisone's own
# documented client-side cache).
JWKS_CACHE_TTL_SECS = 300

# (status, body) for a request, injected so this stays testable offline.
HttpGet = Callable[[str], tuple[int, str]]
HttpPostForm = Callable[[str, dict[str, str]], tuple[int, str]]


class PkceError(Exception):
    pass


class LocalhostRedirect(PkceError):
    def __init__(self) -> None:
        super().__init__(
            "redirect_uri uses the literal hostname localhost; use 127.0.0.1 or ::1 instead (RFC 8252 8.3)"
        )


class NonLoopbackRedirect(PkceError):
    """`redirect_uri` is neither `http://127.0.0.1` nor `http://[::1]` (any port) — includes a
    fully remote host, `https`, or anything else outside the loopback allowlist."""

    def __init__(self) -> None:
        super().__init__("redirect_uri is not a loopback (127.0.0.1 or ::1) http URI")


class StateMismatch(PkceError):
    """Checked before any network call — a forged or crossed-attempt callback must not spend
    the authorization code."""

    def __init__(self) -> None:
        super().__init__("state does not match the one begin_login generated")


class NonceMismatch(PkceError):
    def __init__(self) -> None:
        super().__init__("id token's nonce does not match the one begin_login generated")


class MissingIdToken(PkceError):
    def __init__(self) -> None:
        super().__init__("token endpoint response had no id_token")


class IdTokenInvalid(PkceError):
    def __init__(self) -> None:
        super().__init__("id token did not verify")


class MalformedTokenResponse(PkceError):
    def __init__(self) -> None:
        super().__init__("token endpoint response was not valid JSON")


class LoginAttempt:
    """One in-flight login. Hold this (and only this) between `begin_login` and the matching
    `exchange_code` — it carries the `code_verifier` and `nonce` the exchange needs, and the
    `state`/`redirect_uri` the caller must round-trip through the browser redirect unchanged.
    """

    __slots__ = ("state", "nonce", "code_verifier", "redirect_uri", "authorize_url")

    def __init__(
        self, state: str, nonce: str, code_verifier: str, redirect_uri: str, authorize_url: str
    ) -> None:
        self.state = state
        self.nonce = nonce
        self.code_verifier = code_verifier
        self.redirect_uri = redirect_uri
        # Open this in a browser to start the login. Not a secret itself, but kept out of the
        # redacted repr below along with everything else for simplicity.
        self.authorize_url = authorize_url

    def __repr__(self) -> str:
        return "LoginAttempt(<redacted>)"


class TokenSet:
    __slots__ = ("access_token", "refresh_token", "id_token", "expires_in")

    def __init__(
        self, access_token: str, id_token: str, expires_in: int, refresh_token: str | None = None
    ) -> None:
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.id_token = id_token
        self.expires_in = expires_in

    def __repr__(self) -> str:
        return (
            f"TokenSet(access_token=<redacted>, "
            f"refresh_token={'<redacted>' if self.refresh_token else None}, "
            f"id_token=<redacted>, expires_in={self.expires_in})"
        )


def _check_status(url: str, status: int) -> None:
    if not (200 <= status < 300):
        raise HttpStatusError(url, status)


class PkceClient:
    """Authorization Code + PKCE S256 client for one centarisone issuer/client_id pair. Holds
    no token itself."""

    def __init__(
        self, issuer_url: str, client_id: str, http_get: HttpGet, http_post_form: HttpPostForm
    ) -> None:
        issuer_url = issuer_url.rstrip("/")
        discovery_url = f"{issuer_url}/.well-known/openid-configuration"
        status, body = http_get(discovery_url)
        _check_status(discovery_url, status)
        discovery = core_parse_discovery(json.loads(body))

        # OIDC Discovery 1.0 §4.3: the document's `issuer` must equal the URL it was fetched
        # from.
        if discovery.issuer.rstrip("/") != issuer_url:
            raise IssuerMismatchError(configured=issuer_url, discovered=discovery.issuer)

        jwks_uri = discovery.jwks_uri

        def fetch_jwks() -> JwkSet:
            s, b = http_get(jwks_uri)
            _check_status(jwks_uri, s)
            return JwkSet.from_dict(json.loads(b))

        self._client_id = client_id
        self._authorization_endpoint = discovery.authorization_endpoint
        self._token_endpoint = discovery.token_endpoint
        self._http_post_form = http_post_form
        self._jwks_cache = CachedJwks(JWKS_CACHE_TTL_SECS, fetch_jwks)

    def begin_login(self, redirect_uri: str, scopes: list[str]) -> LoginAttempt:
        """`redirect_uri` must be a loopback URI using the literal IP (`127.0.0.1`/`::1`),
        never `localhost` (`spec/pkce/redirect-uri.md`)."""
        if is_literal_localhost(redirect_uri):
            raise LocalhostRedirect
        if not is_loopback_http_uri(redirect_uri):
            raise NonLoopbackRedirect

        state = generate_opaque_token()
        nonce = generate_opaque_token()
        code_verifier = generate_code_verifier(64)
        code_challenge = code_challenge_s256(code_verifier)

        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": redirect_uri,
            "scope": " ".join(scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": code_challenge,
            "code_challenge_method": "S256",
        }
        authorize_url = f"{self._authorization_endpoint}?{urlencode(params)}"

        return LoginAttempt(
            state=state,
            nonce=nonce,
            code_verifier=code_verifier,
            redirect_uri=redirect_uri,
            authorize_url=authorize_url,
        )

    def exchange_code(self, attempt: LoginAttempt, code: str, returned_state: str) -> TokenSet:
        """Rejects a `state` mismatch *before* any network call (`spec/pkce/pkce-flow.md`)."""
        if not returned_state or not secrets.compare_digest(returned_state, attempt.state):
            raise StateMismatch

        form = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": attempt.redirect_uri,
            "code_verifier": attempt.code_verifier,
            "client_id": self._client_id,
        }
        status, body = self._http_post_form(self._token_endpoint, form)
        _check_status(self._token_endpoint, status)
        try:
            token_resp = json.loads(body)
        except json.JSONDecodeError as e:
            raise MalformedTokenResponse from e

        id_token = token_resp.get("id_token")
        if not id_token:
            raise MissingIdToken

        if not self._verify_id_token_nonce(id_token, attempt.nonce):
            raise NonceMismatch

        return TokenSet(
            access_token=token_resp["access_token"],
            refresh_token=token_resp.get("refresh_token"),
            id_token=id_token,
            expires_in=token_resp["expires_in"],
        )

    def _verify_id_token_nonce(self, id_token: str, expected_nonce: str) -> bool:
        kid = header_kid(id_token)
        if kid is None:
            raise IdTokenInvalid
        try:
            jwk = self._jwks_cache.find(kid)
        except UnknownKidError as e:
            raise IdTokenInvalid from e
        one = JwkSet(keys=[jwk])
        outcome = core_verify_signature(id_token, one)
        if not outcome.ok or outcome.claims is None:
            raise IdTokenInvalid
        nonce_claim = outcome.claims.get("nonce")
        return isinstance(nonce_claim, str) and secrets.compare_digest(nonce_claim, expected_nonce)
