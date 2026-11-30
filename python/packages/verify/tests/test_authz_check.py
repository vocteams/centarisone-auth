"""spec/verify/authz-check.md"""

import json
from pathlib import Path

import pytest

from centarisone.verify import CheckError, Forbidden, Reason, Unauthorized, Unexpected
from centarisone.verify.authz import decode_response

FIXTURE = Path(__file__).parents[4] / "spec" / "verify" / "testcases" / "authz-check.json"

_REASON_EXCEPTIONS: dict[str, type[CheckError]] = {
    "unauthorized": Unauthorized,
    "forbidden": Forbidden,
    "unexpected": Unexpected,
}


def cases():
    return json.loads(FIXTURE.read_text())


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", cases(), ids=lambda c: c["name"])
def test_matches_spec_fixture(case):
    if case["outcome"] == "decision":
        decision = decode_response(case["status"], case["body"])
        assert decision.allowed == case["allowed"], f"case {case['name']!r}"
        assert decision.reason == Reason(case["reason"]), f"case {case['name']!r}"
        assert decision.by == case.get("by"), f"case {case['name']!r}"
    else:
        with pytest.raises(_REASON_EXCEPTIONS[case["reason"]]):
            decode_response(case["status"], case["body"])
