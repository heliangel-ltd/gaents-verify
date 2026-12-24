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

from gaents_verify.records import is_ok, same, state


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
    """Recomputed totals. Amounts are whole micro-dollars: a row whose delta_micro is anything but a JSON integer is counted in
    non_integer_rows, its transaction is unbalanced and sum_micro is None (nothing is rounded)."""
    txn, bad = {}, []
    for i, r in enumerate(rows):
        t, d = r["txn_id"], r.get("delta_micro")
        if type(d) is not int:
            bad.append(i)
            txn[t] = None
        elif txn.setdefault(t, 0) is not None:
            txn[t] += d
    return {"rows": len(rows), "txns": len(txn), "unbalanced_txns": sorted((t for t, v in txn.items() if v != 0), key=str),
            "sum_micro": None if bad else sum(r["delta_micro"] for r in rows), "non_integer_rows": bad}


def compare(stated, recomputed):
    """(PASS / FAIL / OPEN, note or None) for stated totals against recomputed ones. A stated value that differs = FAIL; one that
    is missing cannot be compared, so the check is OPEN, never PASS, unless every total is stated and equal."""
    wrong = [k for k, v in recomputed.items() if k in stated and not same(stated[k], v)]
    missing = [k for k in recomputed if k not in stated]
    if wrong:
        return state(False), "differs from the recompute: " + ", ".join(wrong)
    return (state(None), "not stated, so not compared: " + ", ".join(missing)) if missing else (state(True), None)


STATS_KEYS = {"rows": "ledger_rows", "txns": "txns", "sum_micro": "ledger_sum_micro_usd"}


def verify_export(doc, stats=None):
    """Check a ledger export (or a slice of one). stats: optional published totals to compare with the recompute, either
    {"ledger_rows", "txns", "ledger_sum_micro_usd", "head_hash"} or a document holding them under "stats".

    Returns {"ok", "checks", "notes", "recomputed"}: each check PASS / FAIL / OPEN (could not be checked with what was given);
    ok = no check FAILed."""
    rows = doc.get("ledger")
    if not isinstance(rows, list):
        raise ValueError("the export has no 'ledger' list")
    hs = chain(rows, start_hash(doc))
    head = hs[-1] if hs else start_hash(doc)
    t = totals(rows)
    notes = {}
    checks = {
        "head_hash_matches_chain": state(head == doc.get("head_hash") if doc.get("head_hash") else None),
        "every_txn_balances": state(not t["unbalanced_txns"] if rows else None),
        "ledger_total_is_zero": state(t["sum_micro"] == 0 if rows else None),
    }
    if not doc.get("head_hash"):
        notes["head_hash_matches_chain"] = "the export states no head_hash"
    if not rows:
        notes["every_txn_balances"] = notes["ledger_total_is_zero"] = "the export has no rows"
    if t["non_integer_rows"]:
        notes["every_txn_balances"] = notes["ledger_total_is_zero"] = (
            f"delta_micro is not an integer in {len(t['non_integer_rows'])} row(s), first at row {t['non_integer_rows'][0]} (from 0)")
    stated = doc.get("totals")
    if isinstance(stated, dict):
        checks["stated_totals_match"], notes["stated_totals_match"] = compare(stated, {k: t[k] for k in ("rows", "txns", "sum_micro")})
    if stats is not None:
        s = stats.get("stats", stats)
        checks["published_totals_match"], notes["published_totals_match"] = compare(
            s, {**{v: t[k] for k, v in STATS_KEYS.items()}, "unbalanced_txns": len(t["unbalanced_txns"]), "head_hash": head})
    return {"ok": is_ok(checks), "checks": checks, "notes": {k: v for k, v in notes.items() if v},
            "recomputed": {**t, "head_hash": head}}
