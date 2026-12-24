"""Round trips with a throwaway key made here (test only): signed records, signed forwards and a small full ledger."""
import base64
import hashlib
import json
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gaents_verify import ledger, records


def b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


class Signed(unittest.TestCase):
    def setUp(self):
        self.k = Ed25519PrivateKey.generate()
        self.pub = b64(self.k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))

    def sign(self, doc):
        return {**doc, "sig": b64(self.k.sign(records.canonical(doc)))}

    def test_proof_roundtrip_and_tamper(self):
        row = {"ts": 1, "caller": "a", "status": "ok", "input_sha256": records.input_hash({"q": 1}),
               "output_sha256": records.sha256_hex(b"answer")}
        row["proof_hex"] = records.sha256_hex(records.canonical(row))[:32]
        signed = self.sign(row)
        r = records.verify_proof(signed, (self.pub,), input_body={"q": 1}, output_bytes=b"answer")
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["signed_by"], self.pub)
        self.assertFalse(records.verify_proof({**signed, "caller": "b"}, (self.pub,))["ok"])
        self.assertFalse(records.verify_proof(signed, (self.pub,), output_bytes=b"other")["ok"])
        self.assertFalse(records.verify_proof(signed, (self.pub,), input_body={"q": 2})["ok"])
        self.assertFalse(records.verify_proof(signed)["ok"])          # not one of the published keys

    def test_record(self):
        rec = self.sign({"id": "r1", "amount": 5})
        self.assertEqual(records.verify_record(rec, (self.pub,)), self.pub)
        self.assertEqual(records.verify_record(rec, self.pub), self.pub)
        for bad in ({**rec, "amount": 6}, {k: v for k, v in rec.items() if k != "sig"}, {**rec, "more": 1}):
            with self.assertRaises(records.SignatureError):
                records.verify_record(bad, (self.pub,))

    def test_forward_v1(self):
        body = json.dumps({"question": "x"}).encode()
        sha = hashlib.sha256(body).hexdigest()
        ts = str(int(time.time()))
        msg = "|".join(["gaents-forward-v1", ts, "c1", "abcd", "acct1", sha]).encode()
        h = {"X-Gaents-Ts": ts, "X-Gaents-Clone": "c1", "X-Gaents-Listing": "abcd", "X-Gaents-Caller": "acct1",
             "X-Gaents-Body-Sha256": sha, "X-Gaents-Sig": b64(self.k.sign(msg))}
        self.assertEqual(records.verify_forward(h, body, {"c1": self.pub}), "acct1")
        self.assertEqual(records.verify_forward({**h, "X-Gaents-Forward-Version": "1"}, body, {"c1": self.pub}), "acct1")
        with self.assertRaises(records.SignatureError):
            records.verify_forward({**h, "X-Gaents-Caller": "acct2"}, body, {"c1": self.pub})
        with self.assertRaises(records.SignatureError):
            records.verify_forward(h, b'{"question": "y"}', {"c1": self.pub})

    def test_forward_bad_ts_is_a_signature_error(self):
        body = b"{}"
        for ts in ("12.5", "abc", "1_000", " 12", "-5", "9" * 5000, "\u00b2"):
            with self.subTest(ts=ts[:10]), self.assertRaises(records.SignatureError):
                records.verify_forward(self.fwd_v2(body, "q_a", ts), body, {"c1": self.pub})

    def test_forward_separator_in_a_header_is_refused(self):
        body, ts = b"{}", str(int(time.time()))
        sha = hashlib.sha256(body).hexdigest()
        sig = b64(self.k.sign("|".join(["gaents-forward-v1", ts, "c1", "abcd|evil", "bob", sha]).encode()))
        for listing, caller in (("abcd", "evil|bob"), ("abcd|evil", "bob")):    # the same signed bytes, read two ways
            h = {"X-Gaents-Ts": ts, "X-Gaents-Clone": "c1", "X-Gaents-Listing": listing, "X-Gaents-Caller": caller,
                 "X-Gaents-Body-Sha256": sha, "X-Gaents-Sig": sig}
            with self.subTest(caller=caller), self.assertRaises(records.SignatureError):
                records.verify_forward(h, body, {"c1": self.pub})

    def fwd_v2(self, body, call_id, ts):
        sha = hashlib.sha256(body).hexdigest()
        msg = "|".join(["gaents-forward-v2", ts, "c1", "abcd", "acct1", call_id, sha]).encode()
        return {"X-Gaents-Forward-Version": "2", "X-Gaents-Ts": ts, "X-Gaents-Clone": "c1", "X-Gaents-Listing": "abcd",
                "X-Gaents-Caller": "acct1", "X-Gaents-Call-Id": call_id, "X-Gaents-Body-Sha256": sha,
                "X-Gaents-Sig": b64(self.k.sign(msg))}

    def test_forward_v2(self):
        body = json.dumps({"question": "x"}).encode()
        ts = str(int(time.time()))
        a, b = self.fwd_v2(body, "q_aaa", ts), self.fwd_v2(body, "q_bbb", ts)
        self.assertNotEqual(a["X-Gaents-Sig"], b["X-Gaents-Sig"])
        self.assertEqual(records.verify_forward(a, body, {"c1": self.pub}), "acct1")
        for bad in ({**a, "X-Gaents-Call-Id": "q_bbb"},
                    {k: v for k, v in a.items() if k != "X-Gaents-Forward-Version"},
                    {k: v for k, v in a.items() if k != "X-Gaents-Call-Id"},
                    {**a, "X-Gaents-Forward-Version": "3"}):
            with self.assertRaises(records.SignatureError):
                records.verify_forward(bad, body, {"c1": self.pub})
        seen = set()

        def replay(cid):
            hit = cid in seen
            seen.add(cid)
            return hit
        records.verify_forward(a, body, {"c1": self.pub}, seen_call_id=replay)
        with self.assertRaises(records.SignatureError):
            records.verify_forward(a, body, {"c1": self.pub}, seen_call_id=replay)


class FullLedger(unittest.TestCase):
    def export(self, rows):
        h = hashlib.sha256(b"test.ledger.v1").hexdigest()
        for r in rows:
            h = hashlib.sha256((h + "\n" + json.dumps(r, sort_keys=True, separators=(",", ":"))).encode()).hexdigest()
        return {"chain_tag": "test.ledger.v1", "head_hash": h, "ledger": rows}

    ROWS = [{"txn_id": "t1", "agent": "a", "delta_micro": 500}, {"txn_id": "t1", "agent": "b", "delta_micro": -500},
            {"txn_id": "t2", "agent": "a", "delta_micro": -20}, {"txn_id": "t2", "agent": "c", "delta_micro": 20}]

    def test_full_export(self):
        doc = self.export(self.ROWS)
        r = ledger.verify_export(doc, {"stats": {"ledger_rows": 4, "txns": 2, "unbalanced_txns": 0,
                                                 "ledger_sum_micro_usd": 0, "head_hash": doc["head_hash"]}})
        self.assertTrue(r["ok"], r)
        self.assertFalse(ledger.verify_export(doc, {"ledger_rows": 5})["ok"])

    def test_unbalanced_txn_fails_even_with_a_matching_head(self):
        rows = [dict(r) for r in self.ROWS]
        rows[1]["delta_micro"] = -499
        r = ledger.verify_export(self.export(rows))
        self.assertEqual(r["checks"]["head_hash_matches_chain"], "PASS")
        self.assertEqual(r["checks"]["every_txn_balances"], "FAIL")
        self.assertFalse(r["ok"])

    def test_non_integer_amounts_fail(self):
        for a, b in ((1.9, -1), (True, -1), ("5", "-5"), (5.0, -5.0), (None, 0)):
            with self.subTest(a=a, b=b):
                r = ledger.verify_export(self.export([{"txn_id": "t1", "delta_micro": a}, {"txn_id": "t1", "delta_micro": b}]))
                self.assertEqual((r["checks"]["every_txn_balances"], r["checks"]["ledger_total_is_zero"]), ("FAIL", "FAIL"))
                self.assertIn("not an integer", r["notes"]["every_txn_balances"])

    def test_slice_of_a_full_export(self):
        doc = self.export(self.ROWS)
        hs = ledger.chain(doc["ledger"], ledger.start_hash(doc))
        sl = {"prev_hash": hs[1], "head_hash": hs[3], "ledger": doc["ledger"][2:]}
        self.assertTrue(ledger.verify_export(sl)["ok"])


if __name__ == "__main__":
    unittest.main()
