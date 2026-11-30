"""Exceptional failures (parse-of-a-document-we-trust, I/O) — not an ordinary verification
outcome a caller branches on (see `JwtOutcome` for that)."""

from __future__ import annotations


class CoreError(Exception):
    """Base for every exceptional failure this package raises."""


class DiscoveryError(CoreError):
    """A discovery document failed to parse: not an object, or missing a required field."""


class JwksError(CoreError):
    """A JWKS document failed to parse."""


class UnknownKidError(CoreError):
    """No key was found for a `kid`, even after one refresh."""

    def __init__(self, kid: str | None) -> None:
        self.kid = kid
        super().__init__(f"no key found for kid {kid!r} after refresh")


class IssuerMismatchError(CoreError):
    """OIDC Discovery 1.0 section 4.3: a discovery document's `issuer` must equal the URL it
    was fetched from."""

    def __init__(self, configured: str, discovered: str) -> None:
        self.configured = configured
        self.discovered = discovered
        super().__init__(
            f"discovery issuer {discovered!r} does not match the configured issuer {configured!r}"
        )


class HttpStatusError(CoreError):
    """An injected HTTP fetch callable returned a non-2xx status."""

    def __init__(self, url: str, status: int) -> None:
        self.url = url
        self.status = status
        super().__init__(f"http fetch of {url} returned status {status}")
