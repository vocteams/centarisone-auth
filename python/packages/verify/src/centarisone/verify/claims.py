"""`AccessClaims`: the neutral claim set centarisone puts in a user access token. Mirrors
centarisone's own `AccessClaims` exactly — never invent a claim not in that contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

_REQUIRED_FIELDS = ("iss", "sub", "aud", "exp", "iat", "jti", "client_id", "scope", "sid")


@dataclass(frozen=True)
class AccessClaims:
    iss: str
    sub: str
    aud: str
    exp: int
    iat: int
    jti: str
    client_id: str
    scope: str
    sid: str
    email: str | None = None
    name: str | None = None
    org_id: str | None = None
    roles: list[str] = field(default_factory=list)
    permissions: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccessClaims:
        missing = [f for f in _REQUIRED_FIELDS if f not in data]
        if missing:
            raise ValueError(f"claims missing required field(s): {missing}")
        return cls(
            iss=data["iss"],
            sub=data["sub"],
            aud=data["aud"],
            exp=data["exp"],
            iat=data["iat"],
            jti=data["jti"],
            client_id=data["client_id"],
            scope=data["scope"],
            sid=data["sid"],
            email=data.get("email"),
            name=data.get("name"),
            org_id=data.get("org_id"),
            roles=list(data.get("roles", [])),
            permissions=list(data.get("permissions", [])),
        )
