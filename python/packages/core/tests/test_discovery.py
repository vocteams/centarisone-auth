"""spec/core/discovery.md"""

import json
from pathlib import Path

import pytest

from centarisone.core import CoreError, parse_discovery

FIXTURE = Path(__file__).parents[4] / "spec" / "core" / "testcases" / "discovery.json"


def cases():
    return json.loads(FIXTURE.read_text())


def test_fixture_is_not_empty():
    assert len(cases()) > 0


@pytest.mark.parametrize("case", cases(), ids=lambda c: c["name"])
def test_matches_spec_fixture(case):
    document = case["document"]
    if case.get("error"):
        with pytest.raises(CoreError):
            parse_discovery(document)
        return

    discovery = parse_discovery(document)
    assert discovery.issuer == case["issuer"]
    assert discovery.authorization_endpoint == case["authorization_endpoint"]
    assert discovery.token_endpoint == case["token_endpoint"]
    assert discovery.jwks_uri == case["jwks_uri"]
