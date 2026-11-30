"""spec/verify/access-token.md"""

import json
from pathlib import Path

import pytest
from centarisone.core import JwkSet

from centarisone.verify import RejectReason, VerifyError
from centarisone.verify.token import verify_with_jwks

FIXTURE = Path(__file__).parents[4] / "spec" / "verify" / "testcases" / "access-token.json"

_REASONS = {
    "signature": RejectReason.SIGNATURE,
    "wrong_typ": RejectReason.WRONG_TYP,
    "wrong_issuer": RejectReason.WRONG_ISSUER,
    "expired": RejectReason.EXPIRED,
    "wrong_audience": RejectReason.WRONG_AUDIENCE,
}


def fixture():
    return json.loads(FIXTURE.read_text())


def test_fixture_is_not_empty():
    assert len(fixture()["cases"]) > 0


@pytest.mark.parametrize("case", fixture()["cases"], ids=lambda c: c["name"])
def test_matches_spec_fixture(case):
    fx = fixture()
    jwks = JwkSet.from_dict(fx["jwks"])

    if case["outcome"] == "ok":
        claims = verify_with_jwks(
            case["token"], jwks, fx["configured_issuer"], fx["configured_audience"], fx["now"]
        )
        expected = case["claims"]
        assert claims.iss == expected["iss"]
        assert claims.sub == expected["sub"]
        assert claims.aud == expected["aud"]
        assert claims.exp == expected["exp"]
        assert claims.iat == expected["iat"]
        assert claims.jti == expected["jti"]
        assert claims.client_id == expected["client_id"]
        assert claims.scope == expected["scope"]
        assert claims.sid == expected["sid"]
        assert claims.email == expected.get("email")
        assert claims.name == expected.get("name")
        assert claims.org_id == expected.get("org_id")
        assert claims.roles == expected.get("roles", [])
        assert claims.permissions == expected.get("permissions", [])
    else:
        with pytest.raises(VerifyError) as exc_info:
            verify_with_jwks(
                case["token"], jwks, fx["configured_issuer"], fx["configured_audience"], fx["now"]
            )
        assert exc_info.value.reason == _REASONS[case["reason"]], f"case {case['name']!r}"
