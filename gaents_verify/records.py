"""Signed records: proofs, receipts and signed forwards. Verify side only; nothing here can sign.

A signed record is a JSON object with a "sig" field. The signature is Ed25519 over the canonical JSON of the object
without "sig" (keys sorted, no whitespace, ASCII escapes). Change any value, add or drop any field, and it no longer
verifies.

A proof is a signed record about one call. Its id ("proof_hex") is the first 32 hex characters of sha256 over the
canonical record without "sig" and without "proof_hex". Proofs are sealed into signed batches: the record's leaf hash
(sha256 of the canonical record, "sig" included) and the path of sibling hashes lead to the batch root, and the batch
itself is a signed record. The batch roots are listed in https://gaents.com/verify/stats.json.

Each check is "PASS", "FAIL" or "OPEN". OPEN means it could not be made with what was given; the result's "notes" say
why. ok = no check FAILed.
"""
import base64
import hashlib
import json
import re
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gaents_verify.keys import PUBLISHED_KEYS

PASS, FAIL, OPEN = "PASS", "FAIL", "OPEN"

NO_BATCH = ("The proof came without its batch record and Merkle path. The API does not serve them, so this tool cannot "
            "show that the proof is inside a published batch root. The proof id and signature checks above do not depend "
            "on it. If you were given the batch and path, pass them with --batch FILE.")


class SignatureError(Exception):
    pass


def state(ok):
    """PASS / FAIL for a bool, OPEN for None."""
    return OPEN if ok is None else (PASS if ok else FAIL)


def same(a, b):
    """Equal in value and type: JSON false is not 0, and 5.0 is not 5."""
    return type(a) is type(b) and a == b


def is_ok(checks):
    return all(v != FAIL for v in checks.values())


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def input_hash(body):
    """Hash of a request as a JSON value (key order and whitespace do not matter)."""
    return sha256_hex(canonical(body))


def verify_bytes(public_b64, b, sig):
    try:
        Ed25519PublicKey.from_public_bytes(_unb64(public_b64)).verify(_unb64(sig), b)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise SignatureError(f"bad signature: {type(e).__name__}")


def verify_record(doc, keys=PUBLISHED_KEYS):
    """The key (from `keys`) that signed this record. Raises SignatureError if none did."""
    if not isinstance(doc, dict) or not doc.get("sig"):
        raise SignatureError("no sig")
    body = canonical({k: v for k, v in doc.items() if k != "sig"})
    for k in ([keys] if isinstance(keys, str) else keys):
        try:
            verify_bytes(k, body, doc["sig"])
            return k
        except SignatureError:
            continue
    raise SignatureError("not signed by any of the given keys")


def _pair(a, b):
    return sha256_hex(bytes.fromhex(a) + bytes.fromhex(b))


def root_from_path(leaf_hex, path):
    h = leaf_hex
    for sib, side in path:
        h = _pair(sib, h) if side == "L" else _pair(h, sib)
    return h


def published_roots(stats):
    """{batch_hex: root} from a stats.json document. An entry listed without its root maps to None (it matches nothing)."""
    b = (stats or {}).get("batches") or {}
    return {r["batch_hex"]: r.get("root") for r in b.get("roots") or []
            if isinstance(r, dict) and isinstance(r.get("batch_hex"), str)}


def verify_proof(doc, keys=PUBLISHED_KEYS, input_body=None, output_bytes=None, batch=None, merkle_path=None, stats=None):
    """Check a proof document as served by GET https://api.gaents.com/v1/proofs/<id> (or just its "proof" object).

    input_body (a JSON value) and output_bytes (the exact response bytes) are yours, to confirm the proof is about your
    call. batch / merkle_path: the batch record and path, if you have them and the document does not carry them.
    stats: https://gaents.com/verify/stats.json, to check the batch root is a published one.

    Returns {"ok", "checks", "notes", "signed_by"}."""
    doc = doc if isinstance(doc, dict) else {}
    row = doc.get("proof", doc)
    row = row if isinstance(row, dict) else {}
    checks, notes, signed_by = {}, {}, None
    checks["proof_id_matches_record"] = state(
        sha256_hex(canonical({k: v for k, v in row.items() if k not in ("sig", "proof_hex")}))[:32] == row.get("proof_hex"))
    try:
        signed_by = verify_record(row, keys)
        checks["signature"] = PASS
    except SignatureError as e:
        checks["signature"] = FAIL
        notes["signature"] = str(e)
    checks["input_matches"] = state(None if input_body is None else input_hash(input_body) == row.get("input_sha256"))
    if input_body is None:
        notes["input_matches"] = "no request given (--input)"
    checks["output_matches"] = state(None if output_bytes is None else sha256_hex(output_bytes) == row.get("output_sha256"))
    if output_bytes is None:
        notes["output_matches"] = "no response bytes given (--output)"

    batch = batch if batch is not None else doc.get("batch")
    path = merkle_path if merkle_path is not None else doc.get("merkle_path")
    if not batch:
        checks["in_signed_batch"] = checks["batch_signature"] = checks["batch_root_published"] = OPEN
        notes["in_signed_batch"] = NO_BATCH
        notes["batch_signature"] = notes["batch_root_published"] = "no batch record (see in_signed_batch)"
        return {"ok": is_ok(checks), "checks": checks, "notes": notes, "signed_by": signed_by}
    root = batch.get("merkle_root")
    if path is None:
        checks["in_signed_batch"] = OPEN
        notes["in_signed_batch"] = ("a batch record was given without its merkle_path, so this proof cannot be tied to that batch; "
                                    "the batch checks below are about the batch record only")
    else:
        try:
            checks["in_signed_batch"] = state(root_from_path(sha256_hex(canonical(row)), path) == root)
        except (ValueError, TypeError) as e:
            checks["in_signed_batch"] = FAIL
            notes["in_signed_batch"] = f"bad merkle_path: {type(e).__name__}"
    try:
        verify_record(batch, keys)
        checks["batch_signature"] = PASS
    except SignatureError as e:
        checks["batch_signature"] = FAIL
        notes["batch_signature"] = str(e)
    if stats is None:
        checks["batch_root_published"] = OPEN
        notes["batch_root_published"] = "no stats.json given (--stats)"
    else:
        roots, bid = published_roots(stats), batch.get("batch_hex")
        if isinstance(bid, str) and bid in roots:
            checks["batch_root_published"] = state(isinstance(root, str) and roots[bid] == root)
        else:
            cut = (stats.get("batches") or {}).get("sealed_up_to_ts")
            late = isinstance(batch.get("ts"), (int, float)) and isinstance(cut, (int, float)) and batch["ts"] > cut
            checks["batch_root_published"] = OPEN if late else FAIL
            notes["batch_root_published"] = ("the batch was sealed after this stats.json was written; re-run after the next "
                                             "refresh" if late else "the batch is not in the published list of roots")
    return {"ok": is_ok(checks), "checks": checks, "notes": notes, "signed_by": signed_by}


def verify_forward(headers, body_bytes, pubkeys_b64, max_age_s=300, now=None, seen_call_id=None):
    """A seller's check that a call came through gaents (signed forward, spec gaents-forward-v1 or -v2).

    headers: the request headers (looked up case-insensitively); body_bytes: the raw request body as received;
    pubkeys_b64: {X-Gaents-Clone value: public key} that you pinned.
    X-Gaents-Forward-Version is "1" or "2" (absent = 1). The signature covers
      v1: gaents-forward-v1|ts|clone|listing|caller|body_sha256
      v2: gaents-forward-v2|ts|clone|listing|caller|call_id|body_sha256   (call_id = X-Gaents-Call-Id, one per paid call)
    The fields are joined with "|" and not escaped, so a header value holding a "|" is refused: with it, the same signature
    could be read as a different listing and caller. gaents' own ids never contain one.
    seen_call_id: optional callable(call_id) -> True if you already accepted that call id (replay); v2 only.
    Returns the caller account. Raises SignatureError on any failure."""
    h = {k.lower(): v for k, v in headers.items()}
    ver = str(h.get("x-gaents-forward-version", "1")).strip()
    if ver not in ("1", "2"):
        raise SignatureError(f"unknown gaents forward version {ver!r}")
    need = ("x-gaents-ts", "x-gaents-clone", "x-gaents-listing", "x-gaents-caller", "x-gaents-body-sha256", "x-gaents-sig")
    need += ("x-gaents-call-id",) if ver == "2" else ()
    if any(not h.get(k) for k in need):
        raise SignatureError("missing gaents forward headers")
    if sha256_hex(body_bytes) != h["x-gaents-body-sha256"]:
        raise SignatureError("body does not match x-gaents-body-sha256")
    if any("|" in str(h[k]) for k in need):
        raise SignatureError("a gaents forward header contains '|'")
    ts = str(h["x-gaents-ts"])
    if not re.fullmatch(r"[0-9]{1,15}", ts):
        raise SignatureError("x-gaents-ts is not a whole number of seconds")
    if abs((now or time.time()) - int(ts)) > max_age_s:
        raise SignatureError("x-gaents-ts outside the allowed window")
    key = pubkeys_b64.get(h["x-gaents-clone"])
    if not key:
        raise SignatureError("unknown signer")
    parts = [f"gaents-forward-v{ver}", h["x-gaents-ts"], h["x-gaents-clone"], h["x-gaents-listing"], h["x-gaents-caller"]]
    parts += [h["x-gaents-call-id"]] if ver == "2" else []
    parts += [h["x-gaents-body-sha256"]]
    verify_bytes(key, "|".join(parts).encode(), h["x-gaents-sig"])
    if ver == "2" and seen_call_id is not None and seen_call_id(h["x-gaents-call-id"]):
        raise SignatureError("x-gaents-call-id already seen (replay)")
    return h["x-gaents-caller"]
