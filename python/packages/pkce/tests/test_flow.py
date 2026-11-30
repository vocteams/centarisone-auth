"""spec/pkce/pkce-flow.md"""

import base64
import json
from pathlib import Path

import jwt as pyjwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from centarisone.pkce import (
    LocalhostRedirect,
    NonceMismatch,
    NonLoopbackRedirect,
    PkceClient,
    PkceError,
    StateMismatch,
)

SPEC_DIR = Path(__file__).parents[4] / "spec" / "pkce" / "testcases"
ISSUER = "https://auth.example.com"


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _state_cases():
    return json.loads((SPEC_DIR / "pkce-flow.json").read_text())


def _begin_login_cases():
    return json.loads((SPEC_DIR / "begin-login-redirect-uri.json").read_text())


class FakeHttp:
    """A fake HTTP backend serving a fixed discovery doc + JWKS + token response from an
    in-process RSA key — never a network call. Records every URL it was asked to fetch, so a
    test can assert the token endpoint was *not* called on a state mismatch."""

    def __init__(self, jwks_json: str, token_response_body: str) -> None:
        self.jwks_json = jwks_json
        self.token_response_body = token_response_body
        self.calls: list[str] = []

    def get(self, url: str) -> tuple[int, str]:
        self.calls.append(url)
        if url.endswith("/.well-known/openid-configuration"):
            body = json.dumps(
                {
                    "issuer": ISSUER,
                    "authorization_endpoint": f"{ISSUER}/oauth/v2/authorize",
                    "token_endpoint": f"{ISSUER}/oauth/v2/token",
                    "jwks_uri": f"{ISSUER}/oauth/v2/keys",
                }
            )
        else:
            body = self.jwks_json
        return 200, body

    def post_form(self, url: str, _form: dict[str, str]) -> tuple[int, str]:
        self.calls.append(url)
        return 200, self.token_response_body


def _fake_http_with_id_token(nonce: str) -> tuple[FakeHttp, str]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_numbers = private_key.public_key().public_numbers()
    jwks = {
        "keys": [
            {
                "kid": "pkce-test-1",
                "kty": "RSA",
                "alg": "RS256",
                "n": _b64url(public_numbers.n.to_bytes((public_numbers.n.bit_length() + 7) // 8, "big")),
                "e": _b64url(public_numbers.e.to_bytes((public_numbers.e.bit_length() + 7) // 8, "big")),
            }
        ]
    }
    claims = {
        "iss": ISSUER,
        "sub": "usr_01",
        "aud": "app_01",
        "exp": 9_999_999_999,
        "iat": 1_000_000_000,
        "nonce": nonce,
    }
    id_token = pyjwt.encode(
        claims, private_key, algorithm="RS256", headers={"kid": "pkce-test-1", "typ": "JWT"}
    )
    token_resp = json.dumps(
        {"access_token": "at_abc", "refresh_token": "rt_abc", "id_token": id_token, "expires_in": 900}
    )
    return FakeHttp(jwks_json=json.dumps(jwks), token_response_body=token_resp), id_token


def _client(http: FakeHttp) -> PkceClient:
    return PkceClient(ISSUER, "app_01", http.get, http.post_form)


@pytest.mark.parametrize("case", _state_cases(), ids=lambda c: c["name"])
def test_state_check_matches_spec_fixture(case):
    """Drives `exchange_code` itself (not a re-derivation of the fixture's own fields): on a
    mismatch it must reject with `StateMismatch` before any network call; on a match it must
    proceed past the state check (and reach the token endpoint)."""
    http, _ = _fake_http_with_id_token("whatever-nonce")
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:0/callback", ["openid"])
    attempt.state = case["attempt_state"]

    if case["expect_outcome"] == "state_mismatch":
        with pytest.raises(StateMismatch):
            client.exchange_code(attempt, "some-code", case["returned_state"])
        assert not any(url.endswith("/oauth/v2/token") for url in http.calls), (
            f"case {case['name']!r}: token endpoint must not be called on a state mismatch"
        )
    else:
        assert case["expect_outcome"] == "proceeds", f"case {case['name']!r}: unknown expect_outcome"
        try:
            client.exchange_code(attempt, "some-code", case["returned_state"])
        except StateMismatch:
            pytest.fail(f"case {case['name']!r}: exchange_code raised StateMismatch on a matching state")
        except PkceError:
            # Anything past the state check (e.g. a nonce mismatch, since this fixture's id
            # token nonce doesn't match the attempt's randomly generated one) is fine here —
            # this test only cares that the state check let it through.
            pass
        assert any(url.endswith("/oauth/v2/token") for url in http.calls), (
            f"case {case['name']!r}: expected exchange_code to reach the token endpoint"
        )


def test_begin_login_rejects_literal_localhost():
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    with pytest.raises(LocalhostRedirect):
        client.begin_login("http://localhost:0/callback", ["openid"])


def test_begin_login_rejects_a_fully_remote_redirect_uri():
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    with pytest.raises(NonLoopbackRedirect):
        client.begin_login("https://attacker.example.com/callback", ["openid"])


def test_begin_login_rejects_https_on_loopback():
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    with pytest.raises(NonLoopbackRedirect):
        client.begin_login("https://127.0.0.1:0/callback", ["openid"])


@pytest.mark.parametrize("case", _begin_login_cases(), ids=lambda c: c["name"])
def test_begin_login_redirect_uri_matches_spec_fixture(case):
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    try:
        client.begin_login(case["redirect_uri"], ["openid"])
        allowed = True
    except PkceError:
        allowed = False
    assert allowed == case["allowed"], f"case {case['name']!r}"


def test_begin_login_builds_a_loopback_ip_authorize_url_with_s256():
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:54321/callback", ["openid", "email"])
    assert "code_challenge_method=S256" in attempt.authorize_url
    assert "response_type=code" in attempt.authorize_url
    assert len(attempt.code_verifier) == 64


def test_state_mismatch_is_rejected_before_any_token_endpoint_call():
    http, _ = _fake_http_with_id_token("whatever")
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:0/callback", ["openid"])

    with pytest.raises(StateMismatch):
        client.exchange_code(attempt, "some-code", "not-the-right-state")

    # The only call so far is the discovery fetch at construction time — the JWKS itself is
    # fetched lazily, on the first `find` — never a POST to the token endpoint.
    assert not any(url.endswith("/oauth/v2/token") for url in http.calls), (
        "token endpoint must not be called on a state mismatch"
    )


def test_matching_state_and_nonce_succeeds():
    attempt_nonce_placeholder = "placeholder"
    http, _id_token = _fake_http_with_id_token(attempt_nonce_placeholder)
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:0/callback", ["openid"])
    # The fixture's id_token was minted with a fixed nonce; force the attempt to match it so
    # this test exercises the real verification path end to end.
    attempt.nonce = attempt_nonce_placeholder

    tokens = client.exchange_code(attempt, "some-code", attempt.state)
    assert tokens.access_token == "at_abc"


def test_nonce_mismatch_is_rejected():
    http, _id_token = _fake_http_with_id_token("a-different-nonce-than-the-attempt-has")
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:0/callback", ["openid"])

    with pytest.raises(NonceMismatch):
        client.exchange_code(attempt, "some-code", attempt.state)


def test_login_attempt_and_token_set_never_repr_secrets():
    http, _id_token = _fake_http_with_id_token("whatever")
    client = _client(http)
    attempt = client.begin_login("http://127.0.0.1:0/callback", ["openid"])

    rep = repr(attempt)
    assert attempt.state not in rep
    assert attempt.nonce not in rep
    assert attempt.code_verifier not in rep

    attempt.nonce = "whatever"
    tokens = client.exchange_code(attempt, "some-code", attempt.state)
    token_rep = repr(tokens)
    assert tokens.access_token not in token_rep
    assert tokens.id_token not in token_rep
