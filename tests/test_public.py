"""Public smoke tests for the PSI cardinality round."""

from __future__ import annotations

import hashlib
import hmac

from psicard import (
    advance,
    canonical_items,
    derive_token,
    evaluate_round,
    new_context,
    parse_request,
)


def _round(**over):
    raw = {
        "protocol": "psi-cardinality/1",
        "role": "initiator",
        "session": "sess-0001",
        "round": 1,
        "mode": "plain",
        "items": ["alpha", "beta"],
    }
    raw.update(over)
    return raw


def test_public_protocol_must_match_exactly() -> None:
    assert parse_request(_round()) is not None
    assert parse_request(_round(protocol="psi-cardinality/1x")) is None


def test_public_items_fold_case_and_repeats() -> None:
    assert canonical_items([" Web ", "web", "ALICE"]) == ["alice", "web"]


def test_public_blinded_round_needs_a_long_session() -> None:
    short = parse_request(_round(mode="blinded", session="0123456789ab"))
    assert evaluate_round(short)["reason"] == "session-too-short"
    long = parse_request(_round(mode="blinded", session="0123456789abcdef"))
    assert evaluate_round(long)["allowed"] is True


def test_public_stages_cannot_be_skipped() -> None:
    ctx = new_context()
    assert advance(ctx, "compared", {"cardinality": 0}) is False
    assert ctx["stage"] == "received"
    assert advance(ctx, "parsed", parse_request(_round())) is True


def test_public_token_is_keyed_by_the_session() -> None:
    expected = hmac.new(b"sess-0001", b"web", hashlib.sha256).hexdigest()[:16]
    assert derive_token("Web", "sess-0001", 8) == expected