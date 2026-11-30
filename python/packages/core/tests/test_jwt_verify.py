"""spec/core/jwt-verify.md"""

import json
from pathlib import Path

import pytest

from centarisone.core import JwkSet, verify_signature

FIXTURE = Path(__file__).parents[4] / "spec" / "core" / "testcases" / "jwt-verify.json"


def fixture():
    return json.loads(FIXTURE.read_text())


def test_fixture_is_not_empty():
    assert len(fixture()["cases"]) > 0


@pytest.mark.parametrize("case", fixture()["cases"], ids=lambda c: c["name"])
def test_matches_spec_fixture(case):
    jwks = JwkSet.from_dict(fixture()["jwks"])
    outcome = verify_signature(case["token"], jwks)

    if case["outcome"] == "ok":
        assert outcome.outcome == "ok", f"case {case['name']!r} expected ok, got {outcome.outcome}"
        assert outcome.claims == case["claims"], f"case {case['name']!r} claims mismatch"
    else:
        assert outcome.outcome == case["outcome"], f"case {case['name']!r}"
