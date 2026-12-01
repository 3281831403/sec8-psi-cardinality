"""PSI cardinality round: envelope parsing, item folding, token derivation and stages."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import string

STAGES = ("received", "parsed", "canonicalized", "compared", "committed")
PROTOCOL = "psi-cardinality/1"
MODES = ("plain", "blinded")
MAX_ITEMS = 1024
PLAIN_MAX_ITEMS = 128
BLINDED_MIN_SESSION = 8
MAX_ITEM_LEN = 64
MAX_SESSION_LEN = 64
MIN_TOKEN_WIDTH = 8
MAX_TOKEN_WIDTH = 32
_ITEM_CHARS = frozenset(string.ascii_letters + string.digits + "-_.:@")


def canonical_item(item):
    """Fold one item; return None when it is unusable."""
    if not isinstance(item, str):
        return None
    text = item.strip()
    if not 1 <= len(text) <= MAX_ITEM_LEN:
        return None
    for ch in text:
        if ch not in _ITEM_CHARS:
            return None
    return text


def canonical_items(items):
    """Fold a whole item list, dropping repeats and sorting the result."""
    if not isinstance(items, (list, tuple)) or not items or len(items) > MAX_ITEMS:
        return None
    seen = []
    for item in items:
        canon = canonical_item(item)
        if canon is None:
            return None
        seen.append(canon)
    return sorted(seen)


def parse_request(raw):
    """Parse one round envelope into a canonical request record."""
    if not isinstance(raw, dict):
        return None
    if not str(raw.get("protocol", "")).startswith("psi-cardinality"):
        return None
    role = raw.get("role")
    if role not in ("initiator", "responder"):
        return None
    session = raw.get("session")
    if not isinstance(session, str) or not 1 <= len(session) <= MAX_SESSION_LEN:
        return None
    rnd = raw.get("round")
    if not isinstance(rnd, int) or isinstance(rnd, bool) or rnd < 1:
        return None
    mode = raw.get("mode")
    if mode not in MODES:
        return None
    items = canonical_items(raw.get("items"))
    if items is None:
        return None
    return {
        "protocol": PROTOCOL,
        "role": role,
        "session": session,
        "round": rnd,
        "mode": mode,
        "items": items,
    }


def derive_token(item, session, width=16):
    """Derive one keyed token, truncated to ``width`` bytes of hex."""
    canon = canonical_item(item)
    if canon is None or not isinstance(session, str) or not session:
        return None
    if not isinstance(width, int) or isinstance(width, bool):
        return None
    if not MIN_TOKEN_WIDTH <= width <= MAX_TOKEN_WIDTH:
        return None
    digest = hmac.new(
        canon.encode("utf-8"), session.encode("utf-8"), hashlib.sha256
    ).hexdigest()
    return digest[: width * 2]


def derive_tokens(items, session):
    """Derive the token table for a canonical item set."""
    canon = canonical_items(items)
    if canon is None:
        return None
    return {item: derive_token(item, session) for item in canon}


def intersect(local_items, remote_items, session):
    """Compare two folded item sets and report the overlap."""
    local = canonical_items(local_items)
    remote = canonical_items(remote_items)
    if local is None or remote is None:
        return None
    if not isinstance(session, str) or not session:
        return None
    shared = sorted(set(local) & set(remote))
    return {
        "local_size": len(local_items),
        "remote_size": len(remote_items),
        "cardinality": len(shared),
        "intersection": shared,
        "local_tokens": derive_tokens(local, session),
        "remote_tokens": derive_tokens(remote, session),
    }


def evaluate_round(request, policy=None):
    """Apply the round policy to a parsed request."""
    invalid = {"allowed": False, "reason": "invalid-request", "mode": None, "limit": 0}
    if not isinstance(request, dict):
        return invalid
    mode = request.get("mode")
    if mode not in MODES:
        return invalid
    session = request.get("session")
    items = request.get("items")
    if not isinstance(session, str) or not isinstance(items, list) or not items:
        return invalid
    limit = PLAIN_MAX_ITEMS if mode == "plain" else MAX_ITEMS
    if isinstance(policy, dict):
        cap = policy.get("max_items")
        if isinstance(cap, int) and not isinstance(cap, bool) and 1 <= cap < limit:
            limit = cap
        if mode == "blinded" and policy.get("allow_blinded") is False:
            return {"allowed": False, "reason": "blinded-disabled", "mode": mode, "limit": limit}
    if mode == "blinded" and len(session) < BLINDED_MIN_SESSION:
        return {"allowed": False, "reason": "session-too-short", "mode": mode, "limit": limit}
    if len(items) > limit:
        return {"allowed": False, "reason": "too-many-items", "mode": mode, "limit": limit}
    return {"allowed": True, "reason": "ok", "mode": mode, "limit": limit}


def new_context():
    """Create a fresh round context parked at the received stage."""
    return {
        "stage": "received",
        "request": None,
        "result": None,
        "counts": None,
        "applied": [],
        "audit": [],
        "checkpoint": {
            "stage": "received",
            "request": None,
            "result": None,
            "counts": None,
            "applied": [],
        },
    }


def _checkpoint(ctx):
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "request": copy.deepcopy(ctx["request"]),
        "result": copy.deepcopy(ctx["result"]),
        "counts": copy.deepcopy(ctx["counts"]),
        "applied": copy.deepcopy(ctx["applied"]),
    }


def advance(ctx, stage, payload=None):
    """Move exactly one stage forward."""
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) <= current:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if stage != "verified" and not isinstance(payload, dict):
        return False
    if stage == "parsed":
        ctx["request"] = copy.deepcopy(payload)
    elif stage == "canonicalized":
        ctx["request"]["tokens"] = copy.deepcopy(payload.get("tokens") or {})
    elif stage in ("compared", "committed"):
        ctx["result"] = copy.deepcopy(payload)
    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent stage checkpoint."""
    if not isinstance(ctx, dict):
        return None
    ctx["stage"] = "received"
    ctx["request"] = None
    ctx["result"] = None
    ctx["counts"] = None
    ctx["applied"] = []
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def apply_round(ctx, request, remote_items):
    """Commit the compared round exactly once."""
    if not isinstance(ctx, dict) or not isinstance(request, dict):
        return False
    if ctx.get("stage") != "compared":
        ctx["audit"].append("apply-out-of-order")
        return False
    inter = intersect(request.get("items"), remote_items, request.get("session"))
    if inter is None:
        ctx["audit"].append("apply-failed")
        return False
    expected = (ctx.get("result") or {}).get("cardinality")
    if expected != inter["cardinality"]:
        ctx["audit"].append("apply-mismatch")
        return False
    ctx["counts"] = {
        "local_size": inter["local_size"],
        "remote_size": inter["remote_size"],
        "cardinality": inter["cardinality"],
        "intersection": list(inter["intersection"]),
    }
    ctx["applied"] = [request["session"]]
    return advance(
        ctx,
        "committed",
        {
            "cardinality": inter["cardinality"],
            "local_size": inter["local_size"],
            "remote_size": inter["remote_size"],
        },
    )


def _fingerprint(request, remote_raw, cardinality):
    remote = list(remote_raw) if isinstance(remote_raw, (list, tuple)) else []
    payload = {
        "protocol": request.get("protocol"),
        "session": request.get("session"),
        "round": request.get("round"),
        "mode": request.get("mode"),
        "items": list(request.get("items") or []),
        "remote": remote,
        "cardinality": cardinality,
    }
    blob = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_psi(raw, remote_items, policy=None):
    """Drive one full round: parse, fold, compare, commit."""
    ctx = new_context()

    def result(allowed, reason, fingerprint=None):
        counts = ctx.get("counts") or {}
        return {
            "session": (ctx.get("request") or {}).get("session"),
            "allowed": bool(allowed),
            "reason": reason,
            "stage": ctx["stage"],
            "cardinality": counts.get("cardinality", 0),
            "fingerprint": fingerprint,
            "audit": list(ctx["audit"]),
        }

    request = parse_request(raw)
    if request is None:
        ctx["audit"].append("parse-failed")
        return result(False, "invalid-request")
    advance(ctx, "parsed", request)
    advance(
        ctx,
        "canonicalized",
        {"tokens": derive_tokens(request["items"], request["session"])},
    )
    decision = evaluate_round(request, policy)
    if not decision["allowed"]:
        return result(False, decision["reason"], _fingerprint(request, remote_items, 0))
    inter = intersect(request["items"], remote_items, request["session"])
    if inter is None:
        ctx["audit"].append("compare-failed")
        return result(False, "invalid-remote", _fingerprint(request, remote_items, 0))
    advance(ctx, "compared", inter)
    if not apply_round(ctx, request, remote_items):
        rollback(ctx, "apply-failed")
        return result(False, "apply-failed", _fingerprint(request, remote_items, 0))
    counts = ctx["counts"]
    return result(True, "ok", _fingerprint(request, remote_items, counts["cardinality"]))