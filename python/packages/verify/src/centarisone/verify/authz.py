"""A thin client for `POST /api/v1/authz/check`. Contract: `spec/verify/authz-check.md`."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

# (status, body) for a bearer-authenticated JSON POST, injected so this stays testable offline.
HttpPostJsonBearer = Callable[[str, str, str], tuple[int, str]]


class Reason(StrEnum):
    """`reason` the response gives for an allow/deny decision."""

    ROLE = "role"
    POLICY = "policy"
    DENIED_BY_POLICY = "denied_by_policy"
    NO_GRANT = "no_grant"


@dataclass(frozen=True)
class Decision:
    allowed: bool
    reason: Reason
    # The role key or policy name, when `reason` is `role` or `policy`.
    by: str | None = None


@dataclass(frozen=True)
class Resource:
    """Resource attributes a product passes through untouched; `authz/check` interprets
    them."""

    kind: str
    id: str
    attributes: dict[str, Any]


class CheckError(Exception):
    pass


class Unauthorized(CheckError):
    """HTTP 401: the bearer token is invalid or expired."""

    def __init__(self) -> None:
        super().__init__("the access token is invalid or expired")


class Forbidden(CheckError):
    """HTTP 403: no organization selected, or access to it has ended."""

    def __init__(self) -> None:
        super().__init__("no organization selected, or access to it has ended")


class Unexpected(CheckError):
    """Anything else: a status this client doesn't know how to read as a decision, or a 200
    whose body isn't the envelope this client expects."""

    def __init__(self, status: int, detail: str) -> None:
        self.status = status
        self.detail = detail
        super().__init__(f"unexpected response (status {status}): {detail}")


def decode_response(status: int, body: str) -> Decision:
    if status == 401:
        raise Unauthorized
    if status == 403:
        raise Forbidden
    if status != 200:
        raise Unexpected(status, "non-decision status")

    try:
        envelope = json.loads(body)
    except json.JSONDecodeError as e:
        raise Unexpected(status, str(e)) from e

    data = envelope.get("data") if isinstance(envelope, dict) else None
    if data is None:
        raise Unexpected(status, "envelope data was null")

    try:
        reason = Reason(data["reason"])
        allowed = bool(data["allowed"])
    except (KeyError, ValueError) as e:
        raise Unexpected(status, str(e)) from e

    return Decision(allowed=allowed, reason=reason, by=data.get("by"))


def check_permission(
    http_post_json_bearer: HttpPostJsonBearer,
    issuer_url: str,
    access_token: str,
    permission: str,
    resource: Resource,
    context: dict[str, Any],
) -> Decision:
    """POSTs to `<issuer_url>/api/v1/authz/check`. `issuer_url` has no trailing slash
    requirement."""
    body = json.dumps(
        {
            "permission": permission,
            "resource": {"type": resource.kind, "id": resource.id, "attributes": resource.attributes},
            "context": context,
        }
    )
    url = f"{issuer_url.rstrip('/')}/api/v1/authz/check"
    status, resp_body = http_post_json_bearer(url, access_token, body)
    return decode_response(status, resp_body)
