"""PSI cardinality round: envelope parsing, item folding, keyed tokens and stages.

The fixed contract for work order 5521 (confirmed by the on-call and the
privacy-computing team):

* The envelope protocol id must equal :data:`PROTOCOL` as a whole string;
  roles are only ``initiator`` and ``responder``; the session id is 1..64
  characters and must not contain whitespace; the round is a positive
  integer; the mode is only ``plain`` or ``blinded``.
* Each list entry is stripped and lower-cased before it is judged. Folded
  characters must lie in the agreed identifier charset, the folded length
  is 1..64, and both empty lists and over-long lists are invalid.
* Writings that differ only by case are the same item; duplicates are kept
  once and the result is emitted in lexicographic order.
* A token is a keyed hash of a folded item using the session as the HMAC
  key. ``width`` is the number of hash bytes rendered as hexadecimal; a
  width outside the allowed window is invalid.
* Both comparison sides are normalized first; local and remote sizes count
  de-duplicated entries; the intersection is given in lexicographic order.
* Blinded mode rejects sessions shorter than 16 characters outright; plain
  mode caps the list at 128 entries; policy may tighten the cap further or
  switch blinded mode off.
* The pipeline advances one stage at a time
  (received -> parsed -> canonicalized -> compared -> committed). A skip or
  a replay is recorded as an out-of-order event and the context is returned
  as it was. Rollback restores the most recent successful stage checkpoint;
  an already committed state cannot be erased by a late rollback.
* The fingerprint is determined only by protocol, session, round, mode, the
  two normalized lists and the intersection cardinality. Order, case and
  duplicates of the raw lists do not affect it; repeating the same input
  yields the same stages, cardinality and fingerprint. A failed comparison
  leaves no partial result and a retry restarts from the checkpoint.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import string

STAGES = ("received", "parsed", "canonicalized", "compared", "committed")
PROTOCOL = "psi-cardinality/1"
ROLES = ("initiator", "responder")
MODES = ("plain", "blinded")

MAX_ITEMS = 1024  # hard structural ceiling for one item list
PLAIN_MAX_ITEMS = 128  # plain-mode entry cap fixed by the work order
BLINDED_MIN_SESSION = 16  # blinded sessions shorter than this are rejected
MAX_ITEM_LEN = 64
MAX_SESSION_LEN = 64
MIN_TOKEN_WIDTH = 8  # width is counted in digest bytes
MAX_TOKEN_WIDTH = 32

_ITEM_CHARS = frozenset(string.ascii_letters + string.digits + "-_.:@")


def canonical_item(item):
    """Fold one entry (strip surrounding whitespace, then lower-case).

    Return the folded identifier when it passes the charset and length
    rules, otherwise ``None``.
    """
    if not isinstance(item, str):
        return None
    text = item.strip().lower()
    if not 1 <= len(text) <= MAX_ITEM_LEN:
        return None
    for ch in text:
        if ch not in _ITEM_CHARS:
            return None
    return text


def canonical_items(items):
    """Normalize a whole list: fold every entry, drop duplicates, sort.

    Returns the sorted list of folded identifiers, or ``None`` when the
    input is not a non-empty list/tuple within the structural length bound
    or any entry is unusable.
    """
    if not isinstance(items, (list, tuple)) or not items:
        return None
    if len(items) > MAX_ITEMS:
        return None
    folded = set()
    for item in items:
        canon = canonical_item(item)
        if canon is None:
            return None
        folded.add(canon)
    return sorted(folded)


def parse_request(raw):
    """Parse one round envelope into its canonical request record.

    Every contract field is validated strictly; any deviation returns
    ``None`` so the round never reaches a later stage.
    """
    if not isinstance(raw, dict):
        return None
    # The protocol marker must match the agreed version as one whole string;
    # a prefix such as "psi-cardinality/1x" is not accepted.
    if raw.get("protocol") != PROTOCOL:
        return None
    role = raw.get("role")
    if role not in ROLES:
        return None
    session = raw.get("session")
    if (
        not isinstance(session, str)
        or not 1 <= len(session) <= MAX_SESSION_LEN
        or any(ch.isspace() for ch in session)
    ):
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
    """Derive one keyed token: HMAC-SHA256 with the session as the key.

    The message is the folded (stripped and lower-cased) entry. ``width`` is
    the number of digest bytes whose hexadecimal rendering is returned
    (one byte -> two hex characters); widths outside 8..32 are invalid.
    """
    canon = canonical_item(item)
    if canon is None or not isinstance(session, str) or not session:
        return None
    if not isinstance(width, int) or isinstance(width, bool):
        return None
    if not MIN_TOKEN_WIDTH <= width <= MAX_TOKEN_WIDTH:
        return None
    digest = hmac.new(
        session.encode("utf-8"),
        canon.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return digest[: width * 2]


def derive_tokens(items, session):
    """Derive the ``{canonical_item: token}`` table for a canonical set."""
    canon = canonical_items(items)
    if canon is None:
        return None
    return {item: derive_token(item, session) for item in canon}


def intersect(local_items, remote_items, session):
    """Normalize both sides and report overlap, de-duplicated sizes and tokens.

    The sizes count the de-duplicated folded entries on each side and the
    intersection is sorted lexicographically.
    """
    local = canonical_items(local_items)
    remote = canonical_items(remote_items)
    if local is None or remote is None:
        return None
    if not isinstance(session, str) or not session:
        return None
    shared = sorted(set(local) & set(remote))
    return {
        "local_size": len(local),
        "remote_size": len(remote),
        "cardinality": len(shared),
        "intersection": shared,
        "local_tokens": derive_tokens(local, session),
        "remote_tokens": derive_tokens(remote, session),
    }


def evaluate_round(request, policy=None):
    """Apply mode and policy limits to a parsed request.

    ``policy`` may provide ``max_items`` (a positive integer tighter than
    the mode default) and ``allow_blinded: False`` to switch blinded mode
    off. Returns a decision mapping with the effective ``limit``.
    """
    invalid = {
        "allowed": False,
        "reason": "invalid-request",
        "mode": None,
        "limit": 0,
    }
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
            # A policy cap only binds when it tightens the mode ceiling.
            limit = cap
        if mode == "blinded" and policy.get("allow_blinded") is False:
            return {
                "allowed": False,
                "reason": "blinded-disabled",
                "mode": mode,
                "limit": limit,
            }

    if mode == "blinded" and len(session) < BLINDED_MIN_SESSION:
        return {
            "allowed": False,
            "reason": "session-too-short",
            "mode": mode,
            "limit": limit,
        }
    if len(items) > limit:
        return {
            "allowed": False,
            "reason": "too-many-items",
            "mode": mode,
            "limit": limit,
        }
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
    """Snapshot the current successful stage so rollback can restore it."""
    ctx["checkpoint"] = {
        "stage": ctx["stage"],
        "request": copy.deepcopy(ctx["request"]),
        "result": copy.deepcopy(ctx["result"]),
        "counts": copy.deepcopy(ctx["counts"]),
        "applied": copy.deepcopy(ctx["applied"]),
    }


def advance(ctx, stage, payload=None):
    """Move the pipeline exactly one stage forward.

    Only the stage immediately after the current one is accepted. A jump
    (skip) or a repeated stage (replay) appends ``out-of-order:<stage>`` to
    the audit trail and returns ``False`` without changing stage or data.
    A non-dict payload is also refused.
    """
    if not isinstance(ctx, dict) or stage not in STAGES:
        return False
    current = STAGES.index(ctx["stage"]) if ctx.get("stage") in STAGES else -1
    if STAGES.index(stage) != current + 1:
        ctx["audit"].append("out-of-order:" + str(stage))
        return False
    if not isinstance(payload, dict):
        return False

    if stage == "parsed":
        ctx["request"] = copy.deepcopy(payload)
    elif stage == "canonicalized":
        if not isinstance(ctx.get("request"), dict):
            return False
        ctx["request"]["tokens"] = copy.deepcopy(payload.get("tokens") or {})
    elif stage in ("compared", "committed"):
        ctx["result"] = copy.deepcopy(payload)

    ctx["stage"] = stage
    ctx["audit"].append("stage:" + stage)
    _checkpoint(ctx)
    return True


def rollback(ctx, reason="rollback"):
    """Restore the most recent successful stage checkpoint.

    A committed round is durable: a late rollback is audited as
    ``rollback-rejected:committed`` and the committed state is preserved.
    """
    if not isinstance(ctx, dict):
        return None
    if ctx.get("stage") == "committed":
        ctx["audit"].append("rollback-rejected:committed")
        return ctx
    checkpoint = ctx.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None
    ctx["stage"] = checkpoint.get("stage", "received")
    ctx["request"] = copy.deepcopy(checkpoint.get("request"))
    ctx["result"] = copy.deepcopy(checkpoint.get("result"))
    ctx["counts"] = copy.deepcopy(checkpoint.get("counts"))
    ctx["applied"] = copy.deepcopy(checkpoint.get("applied", []))
    ctx["audit"].append("rollback:" + str(reason))
    return ctx


def apply_round(ctx, request, remote_items):
    """Re-compute the comparison and commit the round exactly once."""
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
    """Build the deterministic fingerprint over the agreed determinants.

    The remote list is normalized (strip/lower/dedupe/sort) before entering
    the hash, so raw order, case and duplicates cannot move the fingerprint.
    An un-normalizable remote list uses a deterministic folded fallback so
    repeated failing runs still fingerprint identically.
    """
    remote = canonical_items(remote_raw)
    if remote is None:
        if isinstance(remote_raw, (list, tuple)):
            remote = sorted(
                {
                    item.strip().lower()
                    for item in remote_raw
                    if isinstance(item, str)
                }
            )
        else:
            remote = []
    payload = {
        "protocol": request.get("protocol"),
        "session": request.get("session"),
        "round": request.get("round"),
        "mode": request.get("mode"),
        "items": list(request.get("items") or []),
        "remote": remote,
        "cardinality": cardinality,
    }
    blob = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def run_psi(raw, remote_items, policy=None):
    """Drive one full round: parse, canonicalize, evaluate, compare, commit.

    Returns a report mapping with ``allowed``, ``reason``, ``stage``,
    ``cardinality``, ``fingerprint`` and the audit trail. Every call uses a
    fresh context, so repeated identical inputs are deterministic and a
    failed comparison leaves no committed partial state behind.
    """
    ctx = new_context()

    def report(allowed, reason, fingerprint=None):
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
        return report(False, "invalid-request")

    advance(ctx, "parsed", request)
    advance(
        ctx,
        "canonicalized",
        {"tokens": derive_tokens(request["items"], request["session"])},
    )

    decision = evaluate_round(request, policy)
    if not decision["allowed"]:
        return report(
            False, decision["reason"], _fingerprint(request, remote_items, 0)
        )

    inter = intersect(request["items"], remote_items, request["session"])
    if inter is None:
        ctx["audit"].append("compare-failed")
        return report(
            False, "invalid-remote", _fingerprint(request, remote_items, 0)
        )

    advance(ctx, "compared", inter)
    if not apply_round(ctx, request, remote_items):
        rollback(ctx, "apply-failed")
        return report(
            False, "apply-failed", _fingerprint(request, remote_items, 0)
        )

    counts = ctx["counts"]
    return report(
        True, "ok", _fingerprint(request, remote_items, counts["cardinality"])
    )
