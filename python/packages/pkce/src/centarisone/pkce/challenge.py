"""PKCE S256 challenge derivation, RFC 7636 §4.1-4.2. Contract: `spec/pkce/pkce-challenge.md`."""

from __future__ import annotations

import base64
import hashlib
import secrets

_VERIFIER_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"


def generate_code_verifier(length: int = 64) -> str:
    """A fresh, CSPRNG-generated `code_verifier` of `length` characters (RFC 7636 §4.1:
    43-128). Raises `ValueError` if `length` is outside that range — a caller asking for an
    out-of-spec length is a bug, not a runtime condition to recover from."""
    if not (43 <= length <= 128):
        raise ValueError(f"code_verifier length must be 43-128, got {length}")
    return "".join(secrets.choice(_VERIFIER_CHARS) for _ in range(length))


def code_challenge_s256(code_verifier: str) -> str:
    """`BASE64URL-ENCODE(SHA256(ASCII(code_verifier)))`, no padding."""
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def generate_opaque_token() -> str:
    """A CSPRNG-generated opaque string for `state`/`nonce`: URL-safe, no padding, 32 random
    bytes (256 bits) — far more entropy than needed, but cheap and simple to get right once."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
