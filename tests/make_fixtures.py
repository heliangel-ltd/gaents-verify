#!/usr/bin/env python3
"""Build the test fixtures in tests/fixtures/: made-up proofs, a batch, a stats.json and a ledger export, in the shapes
the live endpoints serve, signed with a throwaway TEST key derived below. The values are invented; no real call, account
or batch is in them. The live service's key never signs these, so they verify only against TEST_PUBKEY.

  python3 tests/make_fixtures.py        # rewrites tests/fixtures/*; the output is deterministic
"""
import base64
import hashlib
import json
import pathlib

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

FIX = pathlib.Path(__file__).resolve().parent / "fixtures"
TEST_KEY = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"gaents-verify test fixtures; not a real key").digest())


def b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


TEST_PUBKEY = b64(TEST_KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sign(doc):
    return {**doc, "sig": b64(TEST_KEY.sign(canonical(doc)))}


def made_up_hex(label, n):
    return sha(label.encode())[:n]


def proof_row(i, request, response):
    row = {"clone_id": "example", "ts": 1800000000.25 + i, "caller": made_up_hex(f"caller {i % 2}", 16),
           "seller": "example-seller", "listing_hex": made_up_hex("listing", 16), "listing": "/v1/chat/completions",
           "method_hex": made_up_hex("listing", 16), "input_sha256": sha(canonical(request)),
           "output_sha256": sha(response), "model_requested": "example/model", "model_reported": "example/model",
           "provider": "example", "prompt_tokens": 12 + i, "completion_tokens": 3, "provider_cost_usd": None,
           "cost_source": "hidden", "modelled_cost_usd": None, "price_charged_usd": 4e-06,
           "quote_id": "q_" + made_up_hex(f"quote {i}", 32), "latency_ms": 900.5 + i, "status": "ok", "http_status": 200,
           "attempts_json": json.dumps({"attempts": 1}), "private_commitment": made_up_hex(f"commitment {i}", 64)}
    row["proof_hex"] = sha(canonical(row))[:32]
    return sign(row)


def pair(a, b):
    return sha(bytes.fromhex(a) + bytes.fromhex(b))


def merkle_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [pair(level[i], level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def merkle_path(leaves, index):
    path, level, i = [], list(leaves), index
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        sib = i ^ 1
        path.append([level[sib], "L" if sib < i else "R"])
        level = [pair(level[j], level[j + 1]) for j in range(0, len(level), 2)]
        i //= 2
    return path


def served(row, batch=None, path=None):
    """The document GET /v1/proofs/<id> returns (the API today serves batch and merkle_path as null)."""
    return {"proof": row, "pubkey": TEST_PUBKEY, "batch": batch, "merkle_path": path,
            "verify": {"ok": True, "note": "the server's own opinion; gaents-verify ignores this field"}}


def ledger_export():
    rows, n = [], 0
    for t, (a, b, amt) in enumerate([("acct-1", "acct-3", 100000), ("acct-2", "acct-3", 50000), ("acct-3", "acct-1", 93)]):
        for agent, d in ((a, amt), (b, -amt)):
            n += 1
            rows.append({"entry_id": f"e{n}", "txn_id": f"t{t + 1}", "agent": agent, "delta_micro": d,
                         "kind": "transfer", "ref": None, "ts": 1800000000.0 + n})
    tag = "example.ledger.v1"
    h = sha(tag.encode())
    for r in rows:
        h = sha((h + "\n" + json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False)).encode())
    return {"chain_tag": tag, "head_hash": h, "ledger": rows, "totals": {"rows": len(rows), "txns": 3, "sum_micro": 0}}


def main():
    FIX.mkdir(exist_ok=True)
    for old in FIX.glob("*"):
        old.unlink()
    request = {"model": "example/model", "messages": [{"role": "user", "content": "Say OK."}]}
    response = b'{"choices":[{"message":{"role":"assistant","content":"OK"}}]}'
    rows = [proof_row(i, request if i == 2 else {"n": i}, response if i == 2 else b"r%d" % i) for i in range(5)]
    leaves = [sha(canonical(r)) for r in rows]
    batch = sign({"batch_hex": made_up_hex("batch", 32), "clone_id": "example", "ts": 1800000100.5,
                  "merkle_root": merkle_root(leaves), "n_proofs": len(rows), "first_proof": rows[0]["proof_hex"],
                  "last_proof": rows[-1]["proof_hex"]})
    export = ledger_export()
    roots = [{"batch_hex": made_up_hex(f"other batch {i}", 32), "root": made_up_hex(f"other root {i}", 64)} for i in range(3)]
    roots.insert(1, {"batch_hex": batch["batch_hex"], "root": batch["merkle_root"]})
    stats = {"format": "gaents.totals.v1", "api_base_url": "https://api.example.invalid/v1", "computed_at": "2027-01-15T08:00:00Z",
             "signing_pubkey": TEST_PUBKEY,
             "stats": {"head_hash": export["head_hash"], "ledger_rows": len(export["ledger"]), "ledger_sum_micro_usd": 0,
                       "txns": 3, "unbalanced_txns": 0},
             "batches": {"count": len(roots), "roots": roots, "sealed_up_to_ts": 1800000200.0}}
    out = {
        "proof.json": served(rows[2]),                                      # as the API serves it today: no batch
        "batch.json": {"batch": batch, "merkle_path": merkle_path(leaves, 2)},  # what an auditor may be given for it
        "proof-batched.json": served(rows[4], batch, merkle_path(leaves, 4)),
        "stats.json": stats,
        "ledger-export.json": export,
        "request.json": request,
    }
    for name, doc in out.items():
        (FIX / name).write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n")
    (FIX / "response.bin").write_bytes(response)


if __name__ == "__main__":
    main()
