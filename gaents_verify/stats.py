"""Totals check: https://gaents.com/verify/stats.json, the published totals.

stats.json (format "gaents.totals.v1") holds:
  stats:          ledger_rows, txns, ledger_sum_micro_usd, unbalanced_txns, head_hash (the running hash over every row)
  batches:        count, roots [{batch_hex, root}], sealed_up_to_ts
  signing_pubkey: the key proofs and batches are signed with
  api_base_url:   where GET /proofs/<id> is served

What can be checked from stats.json alone: the books balance as stated, the head hash is a sha256 hex digest, the batch
count matches the list, each root is well formed and listed once, and the signing key is one this package ships. What
cannot: the ledger rows are not published, so the head hash cannot be recomputed without an export file (--export FILE);
and the roots are listed without their signed batch records, so a root's signature can be checked only when a proof
arrives with its batch record (see records.verify_proof).
"""
import re

from gaents_verify import ledger
from gaents_verify.keys import PUBLISHED_KEYS
from gaents_verify.records import FAIL, OPEN, PASS, SignatureError, is_ok, same, state, verify_record

FORMATS = ("gaents.totals.v1",)
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX32 = re.compile(r"[0-9a-f]{32}")


def verify_stats(stats, keys=PUBLISHED_KEYS, export=None):
    """Check a stats.json document. export: an optional ledger export (or slice) to recompute the head hash from.

    Returns {"ok", "checks", "notes", "totals"}: each check PASS / FAIL / OPEN; ok = no check FAILed."""
    if not isinstance(stats, dict):
        raise ValueError("stats.json is not a JSON object")
    s = stats.get("stats") or {}
    b = stats.get("batches") or {}
    roots = b.get("roots") or []
    checks, notes = {}, {}

    checks["format_known"] = state(stats.get("format") in FORMATS)
    if checks["format_known"] == FAIL:
        notes["format_known"] = f"format {stats.get('format')!r}; this version knows {', '.join(FORMATS)}"
    key = stats.get("signing_pubkey")
    checks["signing_key_is_published"] = state(key in (keys if not isinstance(keys, str) else (keys,)))
    if checks["signing_key_is_published"] == FAIL:
        notes["signing_key_is_published"] = f"{key!r} is not one of the keys this package checks against"
    checks["books_balance"] = state(same(s.get("unbalanced_txns"), 0) and same(s.get("ledger_sum_micro_usd"), 0))
    checks["head_hash_well_formed"] = state(isinstance(s.get("head_hash"), str) and bool(HEX64.fullmatch(s["head_hash"])))

    hexes = [r.get("batch_hex") for r in roots if isinstance(r, dict)]
    checks["batch_count_matches_roots"] = state(same(b.get("count"), len(roots)))
    if checks["batch_count_matches_roots"] == FAIL:
        notes["batch_count_matches_roots"] = f"count {b.get('count')!r}, roots listed {len(roots)}"
    checks["batch_roots_well_formed"] = state(None if not roots else (
        len(hexes) == len(roots)
        and all(isinstance(r.get("batch_hex"), str) and HEX32.fullmatch(r["batch_hex"])
                and isinstance(r.get("root"), str) and HEX64.fullmatch(r["root"]) for r in roots)
        and len(set(hexes)) == len(hexes)))
    if not roots:
        notes["batch_roots_well_formed"] = "no batch roots are listed"

    signed = [r for r in roots if isinstance(r, dict) and r.get("sig")]
    if signed:
        bad = 0
        for r in signed:
            try:
                verify_record(r, keys)
            except SignatureError:
                bad += 1
        checks["batch_root_signatures"] = FAIL if bad else (PASS if len(signed) == len(roots) else OPEN)
        notes["batch_root_signatures"] = f"{len(signed) - bad} of {len(signed)} signed entries verify; {len(roots) - len(signed)} unsigned"
    else:
        checks["batch_root_signatures"] = OPEN
        notes["batch_root_signatures"] = ("stats.json lists each batch as {batch_hex, root} without its signed batch record, so "
                                          "the batch signatures cannot be checked from it. A batch signature is checked when a "
                                          "proof comes with its batch record.")

    if export is None:
        checks["head_hash_recomputed"] = OPEN
        notes["head_hash_recomputed"] = ("the ledger rows are not published, so the head hash cannot be recomputed here; an "
                                         "auditor given an export can pass it with --export FILE")
    else:
        r = ledger.verify_export(export, stats)
        for k, v in r["checks"].items():
            checks[f"export_{k}"] = v
            if k in r["notes"]:
                notes[f"export_{k}"] = r["notes"][k]
        checks["head_hash_recomputed"] = state(r["recomputed"]["head_hash"] == s.get("head_hash"))
        if checks["head_hash_recomputed"] == FAIL:
            notes["head_hash_recomputed"] = (f"recomputed {r['recomputed']['head_hash']}; an export slice that stops before "
                                             "the published head will not match")

    totals = {k: s.get(k) for k in ("ledger_rows", "txns", "ledger_sum_micro_usd", "unbalanced_txns", "head_hash")}
    totals.update(batches=len(roots), sealed_up_to_ts=b.get("sealed_up_to_ts"), computed_at=stats.get("computed_at"))
    return {"ok": is_ok(checks), "checks": checks, "notes": notes, "totals": totals}
