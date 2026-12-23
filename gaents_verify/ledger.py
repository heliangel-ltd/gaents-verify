"""Ledger export checks (for auditors given an export file): the hash chain and the totals.

The ledger rows are not published; https://gaents.com/verify/stats.json publishes only the totals and the head hash. If
you were given an export, this recomputes the head hash and the totals from its rows, so you can compare them with stats.json.

Each ledger row links to the one before it:

    h_0 = sha256(chain_tag)                                  (a full export starts here)
    h_i = sha256(h_(i-1) + "\\n" + canonical_json(row_i))     (hex digests; canonical = keys sorted, no whitespace, UTF-8)

The last h is the head hash. Change, drop, add or reorder any row and the head changes.

A slice of an export carries "prev_hash" (the h just before its first row) instead of "chain_tag", so it can be checked
on its own. A slice should start and end on whole transactions.

The totals: the rows of every transaction (txn_id) sum to 0 (double entry), and so does the whole ledger.
"""
import hashlib
import json

from gaents_verify.records import is_ok, state


def _canonical(row):
    return json.dumps(row, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def start_hash(doc):
    if doc.get("prev_hash"):
        return doc["prev_hash"]
    if doc.get("chain_tag"):
        return hashlib.sha256(doc["chain_tag"].encode()).hexdigest()
    raise ValueError("the export has neither chain_tag nor prev_hash")


def chain(rows, start):
    """Every h_i, in row order."""
    h, out = start, []
    for r in rows:
        h = hashlib.sha256((h + "\n" + _canonical(r)).encode()).hexdigest()
        out.append(h)
    return out


def totals(rows):
    txn = {}
    for r in rows:
        txn[r["txn_id"]] = txn.get(r["txn_id"], 0) + int(r["delta_micro"])
    return {"rows": len(rows), "txns": len(txn), "unbalanced_txns": sorted(t for t, v in txn.items() if v != 0),
            "sum_micro": sum(int(r["delta_micro"]) for r in rows)}


STATS_KEYS = {"rows": "ledger_rows", "txns": "txns", "sum_micro": "ledger_sum_micro_usd"}


def verify_export(doc, stats=None):
    """Check a ledger export (or a slice of one). stats: optional published totals to compare with the recompute, either
    {"ledger_rows", "txns", "ledger_sum_micro_usd", "head_hash"} or a document holding them under "stats".

    Returns {"ok", "checks", "recomputed"}: each check PASS / FAIL / OPEN (could not be checked with what was given);
    ok = no check FAILed."""
    rows = doc.get("ledger")
    if not isinstance(rows, list):
        raise ValueError("the export has no 'ledger' list")
    hs = chain(rows, start_hash(doc))
    head = hs[-1] if hs else start_hash(doc)
    t = totals(rows)
    checks = {
        "head_hash_matches_chain": state(head == doc.get("head_hash") if doc.get("head_hash") else None),
        "every_txn_balances": state(not t["unbalanced_txns"]),
        "ledger_total_is_zero": state(t["sum_micro"] == 0),
    }
    stated = doc.get("totals")
    if isinstance(stated, dict):
        checks["stated_totals_match"] = state(all(stated.get(k) == t[k] for k in ("rows", "txns", "sum_micro") if k in stated))
    if stats is not None:
        s = stats.get("stats", stats)
        checks["published_totals_match"] = state(all(s.get(v) == t[k] for k, v in STATS_KEYS.items() if v in s)
                                                  and s.get("unbalanced_txns", 0) == len(t["unbalanced_txns"])
                                                  and s.get("head_hash", head) == head)
    return {"ok": is_ok(checks), "checks": checks, "recomputed": {**t, "head_hash": head}}
