"""JWKS parsing and a bounded-TTL cache that refreshes once on an unknown `kid`. Contract:
`spec/core/jwks-cache.md`."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from .errors import JwksError, UnknownKidError


@dataclass(frozen=True)
class Jwk:
    """One RSA signing key as published in a JWK Set. Only the fields `centarisone` publishes
    for an RS256 key are kept; others are ignored."""

    kid: str
    kty: str
    n: str  # base64url (no padding) modulus
    e: str  # base64url (no padding) public exponent
    alg: str | None = None


@dataclass(frozen=True)
class JwkSet:
    keys: list[Jwk] = field(default_factory=list)

    @classmethod
    def from_dict(cls, document: dict[str, Any]) -> JwkSet:
        try:
            raw_keys = document.get("keys", [])
            keys = [Jwk(kid=k["kid"], kty=k["kty"], n=k["n"], e=k["e"], alg=k.get("alg")) for k in raw_keys]
        except (KeyError, TypeError) as e:
            raise JwksError(f"failed to parse JWKS: {e}") from e
        return cls(keys=keys)

    def find(self, kid: str) -> Jwk | None:
        return next((k for k in self.keys if k.kid == kid), None)


def _real_clock() -> float:
    return time.time()


class CachedJwks:
    """A JWKS cache in front of a fetcher. `fetch` returns the current set from `jwks_uri`
    (typically an HTTP GET + `JwkSet.from_dict`); the cache decides *when* to call it."""

    def __init__(
        self,
        ttl_secs: float,
        fetch: Callable[[], JwkSet],
        clock: Callable[[], float] = _real_clock,
    ) -> None:
        self._ttl_secs = ttl_secs
        self._fetch = fetch
        self._clock = clock
        self._fetched_at: float | None = None
        self._set: JwkSet | None = None
        # kids already confirmed absent from `_set` by a lookup against *this* fetched
        # generation — so a repeated lookup of the same persistently-unknown kid within the TTL
        # window is a cache hit (a confirmed miss), not another fetch.
        self._confirmed_missing: set[str] = set()
        self.fetch_count = 0

    def find(self, kid: str) -> Jwk:
        """Looks up `kid`. Refreshes from `fetch` once when the cache is stale, empty, or this
        exact `kid` has never been checked against the currently cached set — but a `kid`
        already confirmed absent from a still-fresh set is a cache hit, not another fetch
        (`spec/core/jwks-cache.md`: "the cache does not retry in a loop")."""
        now = self._clock()

        fresh = self._try_fresh(now, kid)
        if fresh is not None:
            found, jwk = fresh
            if found:
                assert jwk is not None
                return jwk
            raise UnknownKidError(kid)

        new_set = self._fetch()
        self.fetch_count += 1
        found_jwk = new_set.find(kid)

        # Carry forward any previously confirmed-missing kids that are still missing from this
        # new set, so cycling between several distinct unknown kids doesn't force a fresh
        # refetch for one just because another one was looked up in between.
        carried_missing = {k for k in self._confirmed_missing if new_set.find(k) is None}
        if found_jwk is None:
            carried_missing.add(kid)

        self._set = new_set
        self._fetched_at = now
        self._confirmed_missing = carried_missing

        if found_jwk is None:
            raise UnknownKidError(kid)
        return found_jwk

    def _try_fresh(self, now: float, kid: str) -> tuple[bool, Jwk | None] | None:
        """`(True, jwk)` or `(False, None)` when the cache can answer `kid` without a fetch — a
        hit, or a `kid` already confirmed missing from the still-fresh cached set. `None` means
        `find` must fetch."""
        if self._fetched_at is None or self._set is None:
            return None
        if now >= self._fetched_at + self._ttl_secs:
            return None
        jwk = self._set.find(kid)
        if jwk is not None:
            return (True, jwk)
        if kid in self._confirmed_missing:
            return (False, None)
        return None
