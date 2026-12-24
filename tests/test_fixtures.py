"""Offline tests on the made-up fixtures (tests/make_fixtures.py; signed with a throwaway TEST key, in the shapes the live
endpoints serve). The checks must pass on them as they are and fail on any one-byte change. One optional test runs against
the live site; it is skipped unless GAENTS_VERIFY_LIVE=1."""
import copy
import json
import os
import pathlib
import subprocess
import sys
import unittest

from gaents_verify import cli, ledger, records, stats
from gaents_verify.records import FAIL, OPEN, PASS

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import make_fixtures  # noqa: E402
from make_fixtures import TEST_PUBKEY  # noqa: E402

FIX = pathlib.Path(__file__).resolve().parent / "fixtures"
PROOF, BATCHED, BATCH, STATS, EXPORT = (FIX / n for n in ("proof.json", "proof-batched.json", "batch.json", "stats.json",
                                                         "ledger-export.json"))
KEYS = (TEST_PUBKEY,)
PK = f"--pubkey={TEST_PUBKEY}"


def load(p):
    return json.loads(p.read_text())


def flip_char(s, i=0):
    """The same string with the character at i changed to a different one of the same kind (hex stays hex)."""
    c = s[i]
    alt = "0123456789abcdef" if c in "0123456789abcdef" else "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
    return s[:i] + alt[(alt.index(c) + 1) % len(alt) if c in alt else 0] + s[i + 1:]


def mutate(v):
    if isinstance(v, bool) or v is None:
        return "x" if v is None else (not v)
    if isinstance(v, (int, float)):
        return v + 1
    return flip_char(v, len(v) // 2) if v else "x"


class Proof(unittest.TestCase):
    """A proof as the API serves it today: no batch record, no Merkle path."""

    def test_passes_with_batch_open(self):
        r = records.verify_proof(load(PROOF), KEYS)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checks"], {"proof_id_matches_record": PASS, "signature": PASS, "input_matches": OPEN,
                                       "output_matches": OPEN, "in_signed_batch": OPEN, "batch_signature": OPEN,
                                       "batch_root_published": OPEN})
        self.assertIn("does not serve them", r["notes"]["in_signed_batch"])
        self.assertEqual(r["signed_by"], TEST_PUBKEY)

    def test_your_request_and_response(self):
        r = records.verify_proof(load(PROOF), KEYS, load(FIX / "request.json"), (FIX / "response.bin").read_bytes())
        self.assertEqual((r["checks"]["input_matches"], r["checks"]["output_matches"]), (PASS, PASS))
        r = records.verify_proof(load(PROOF), KEYS, {"other": 1}, b"other")
        self.assertEqual((r["checks"]["input_matches"], r["checks"]["output_matches"], r["ok"]), (FAIL, FAIL, False))

    def test_published_keys_do_not_sign_test_fixtures(self):
        self.assertFalse(records.verify_proof(load(PROOF))["ok"])
        self.assertEqual(cli.main(["proof", str(PROOF), "--offline"]), 1)

    def test_cli(self):
        self.assertEqual(cli.main(["proof", str(PROOF), PK, "--offline"]), 0)
        self.assertEqual(cli.main([str(PROOF), PK, "--offline"]), 0)                       # no subcommand = a proof
        self.assertEqual(cli.main(["proof", str(PROOF), PK, "--offline", "--input", str(FIX / "request.json"),
                                   "--output", str(FIX / "response.bin")]), 0)
        self.assertEqual(cli.main(["record", str(PROOF), PK]), 1)        # the wrapper document itself is not signed
        self.assertEqual(cli.main(["proof", "--pubkey=" + "B" * 43, str(PROOF), "--offline"]), 1)

    def test_server_verdict_and_pubkey_are_ignored(self):
        d = load(PROOF)
        d["verify"] = {"ok": False}
        d["pubkey"] = "A" * 43
        self.assertTrue(records.verify_proof(d, KEYS)["ok"])

    def test_record_check_on_the_proof_row(self):
        self.assertEqual(records.verify_record(load(PROOF)["proof"], KEYS), TEST_PUBKEY)

    def test_flip_one_byte_in_the_file_fails(self):
        raw = PROOF.read_bytes()
        i = raw.index(load(PROOF)["proof"]["output_sha256"].encode()) + 5
        bad = json.loads(raw[:i] + bytes([raw[i] ^ 0x01]) + raw[i + 1:])     # one bit, one byte; still parses
        self.assertFalse(records.verify_proof(bad, KEYS)["ok"])

    def test_every_field_mutated_fails(self):
        doc = load(PROOF)
        for k in doc["proof"]:
            with self.subTest(field=k):
                d = copy.deepcopy(doc)
                d["proof"][k] = mutate(d["proof"][k])
                self.assertFalse(records.verify_proof(d, KEYS)["ok"])

    def test_added_or_dropped_field_fails(self):
        d = load(PROOF)
        d["proof"]["extra"] = 1
        self.assertFalse(records.verify_proof(d, KEYS)["ok"])
        d = load(PROOF)
        d["proof"].pop("ts")
        self.assertFalse(records.verify_proof(d, KEYS)["ok"])


class Batch(unittest.TestCase):
    """The batch-inclusion code path, for a proof that carries its batch or one given with --batch."""

    def test_batched_proof_passes(self):
        r = records.verify_proof(load(BATCHED), KEYS, stats=load(STATS))
        self.assertTrue(r["ok"], r)
        for k in ("in_signed_batch", "batch_signature", "batch_root_published"):
            self.assertEqual(r["checks"][k], PASS, k)

    def test_supplied_batch_and_path(self):
        b = load(BATCH)
        r = records.verify_proof(load(PROOF), KEYS, batch=b["batch"], merkle_path=b["merkle_path"], stats=load(STATS))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checks"]["in_signed_batch"], PASS)
        self.assertEqual(cli.main(["proof", str(PROOF), PK, "--batch", str(BATCH), "--stats", str(STATS), "--offline"]), 0)

    def test_without_stats_the_published_root_is_open(self):
        r = records.verify_proof(load(BATCHED), KEYS)
        self.assertEqual(r["checks"]["batch_root_published"], OPEN)
        self.assertTrue(r["ok"])
        self.assertEqual(cli.main(["proof", str(BATCHED), PK, "--offline"]), 0)

    def test_batch_mutations_fail(self):
        doc = load(BATCHED)
        d = copy.deepcopy(doc)
        d["merkle_path"][0][0] = flip_char(d["merkle_path"][0][0], 7)
        self.assertEqual(records.verify_proof(d, KEYS)["checks"]["in_signed_batch"], FAIL)
        d = copy.deepcopy(doc)
        d["merkle_path"][-1][1] = "L" if d["merkle_path"][-1][1] == "R" else "R"    # the last step: a real sibling
        self.assertEqual(records.verify_proof(d, KEYS)["checks"]["in_signed_batch"], FAIL)
        d = copy.deepcopy(doc)
        d["batch"]["n_proofs"] += 1
        self.assertEqual(records.verify_proof(d, KEYS)["checks"]["batch_signature"], FAIL)
        b = load(BATCH)                                   # a path for another member of the same batch
        self.assertFalse(records.verify_proof(load(BATCHED), KEYS, merkle_path=b["merkle_path"])["ok"])

    def test_batch_without_a_path_is_still_checked(self):
        d = load(BATCHED)
        d["merkle_path"] = None
        r = records.verify_proof(d, KEYS, stats=load(STATS))
        self.assertEqual([r["checks"][k] for k in ("in_signed_batch", "batch_signature", "batch_root_published")], [OPEN, PASS, PASS])
        self.assertIn("without its merkle_path", r["notes"]["in_signed_batch"])
        d["batch"]["n_proofs"] += 1
        r = records.verify_proof(d, KEYS)
        self.assertEqual((r["checks"]["batch_signature"], r["ok"]), (FAIL, False))

    def test_published_entry_without_its_root_fails(self):
        st, bid = load(STATS), load(BATCH)["batch"]["batch_hex"]
        for r_ in st["batches"]["roots"]:
            if r_["batch_hex"] == bid:
                del r_["root"]
        self.assertEqual(records.verify_proof(load(BATCHED), KEYS, stats=st)["checks"]["batch_root_published"], FAIL)
        d = load(BATCHED)
        del d["batch"]["merkle_root"]                                # nothing on both sides is not a match
        self.assertEqual(records.verify_proof(d, KEYS, stats=st)["checks"]["batch_root_published"], FAIL)
        d["batch"]["batch_hex"] = [bid]
        self.assertEqual(records.verify_proof(d, KEYS, stats=load(STATS))["checks"]["batch_root_published"], FAIL)

    def test_root_not_published(self):
        st = load(STATS)
        st["batches"]["roots"] = [r for r in st["batches"]["roots"] if r["batch_hex"] != load(BATCH)["batch"]["batch_hex"]]
        self.assertEqual(records.verify_proof(load(BATCHED), KEYS, stats=st)["checks"]["batch_root_published"], FAIL)
        st["batches"]["sealed_up_to_ts"] = 1.0                       # sealed after stats.json was written: OPEN, not FAIL
        r = records.verify_proof(load(BATCHED), KEYS, stats=st)
        self.assertEqual(r["checks"]["batch_root_published"], OPEN)
        self.assertTrue(r["ok"])
        st = load(STATS)
        for r_ in st["batches"]["roots"]:
            if r_["batch_hex"] == load(BATCH)["batch"]["batch_hex"]:
                r_["root"] = flip_char(r_["root"], 3)
        self.assertEqual(records.verify_proof(load(BATCHED), KEYS, stats=st)["checks"]["batch_root_published"], FAIL)


class Stats(unittest.TestCase):
    def test_passes(self):
        r = stats.verify_stats(load(STATS), KEYS)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checks"]["batch_root_signatures"], OPEN)
        self.assertEqual(r["checks"]["head_hash_recomputed"], OPEN)
        self.assertEqual(r["totals"]["batches"], 4)
        self.assertEqual(cli.main(["stats", str(STATS), PK, "--offline"]), 0)

    def test_published_keys_are_not_the_test_key(self):
        self.assertEqual(stats.verify_stats(load(STATS))["checks"]["signing_key_is_published"], FAIL)

    def test_bad_totals_fail(self):
        for path, value, check in ((("stats", "unbalanced_txns"), 1, "books_balance"),
                                   (("stats", "ledger_sum_micro_usd"), 5, "books_balance"),
                                   (("stats", "head_hash"), "xyz", "head_hash_well_formed"),
                                   (("batches", "count"), 5, "batch_count_matches_roots"),
                                   (("format",), "gaents.totals.v9", "format_known")):
            with self.subTest(check=check):
                st = load(STATS)
                tgt = st
                for p in path[:-1]:
                    tgt = tgt[p]
                tgt[path[-1]] = value
                r = stats.verify_stats(st, KEYS)
                self.assertEqual(r["checks"][check], FAIL)
                self.assertFalse(r["ok"])
        st = load(STATS)
        st["batches"]["roots"].append(dict(st["batches"]["roots"][0]))   # listed twice
        st["batches"]["count"] += 1
        self.assertEqual(stats.verify_stats(st, KEYS)["checks"]["batch_roots_well_formed"], FAIL)

    def test_wrong_json_types_fail(self):
        for path, value, check in ((("stats", "unbalanced_txns"), False, "books_balance"),
                                   (("stats", "ledger_sum_micro_usd"), 0.0, "books_balance"),
                                   (("batches", "count"), 4.0, "batch_count_matches_roots")):
            with self.subTest(field=path[-1]):
                st = load(STATS)
                st[path[0]][path[1]] = value
                self.assertEqual(stats.verify_stats(st, KEYS)["checks"][check], FAIL)
        for bad in (["ab"], {"a": 1}, None, 5):
            with self.subTest(batch_hex=bad):
                st = load(STATS)
                st["batches"]["roots"][0]["batch_hex"] = bad
                self.assertEqual(stats.verify_stats(st, KEYS)["checks"]["batch_roots_well_formed"], FAIL)

    def test_no_roots_listed_is_open(self):
        st = load(STATS)
        st["batches"].update(roots=[], count=0)
        self.assertEqual(stats.verify_stats(st, KEYS)["checks"]["batch_roots_well_formed"], OPEN)

    def test_unsigned_roots_are_not_reported_as_verified(self):
        b, st = load(BATCH)["batch"], load(STATS)
        entry = make_fixtures.sign({"batch_hex": b["batch_hex"], "root": b["merkle_root"]})
        st["batches"]["roots"][1] = entry                                # one signed, three unsigned
        r = stats.verify_stats(st, KEYS)
        self.assertEqual(r["checks"]["batch_root_signatures"], OPEN)
        self.assertIn("1 of 1 signed entries verify; 3 unsigned", r["notes"]["batch_root_signatures"])
        st["batches"].update(roots=[entry], count=1)                     # every entry signed
        self.assertEqual(stats.verify_stats(st, KEYS)["checks"]["batch_root_signatures"], PASS)

    def test_signed_root_entries_are_checked_when_present(self):
        st = load(STATS)
        b = load(BATCH)["batch"]
        st["batches"]["roots"][1] = {**b, "root": b["merkle_root"]}      # a root entry carrying its signed batch record
        r = stats.verify_stats(st, KEYS)
        self.assertEqual(r["checks"]["batch_root_signatures"], FAIL)    # "root" was added after signing
        st["batches"]["roots"][1] = {"batch_hex": b["batch_hex"], "root": b["merkle_root"], "sig": b["sig"]}
        self.assertEqual(stats.verify_stats(st, KEYS)["checks"]["batch_root_signatures"], FAIL)


class Export(unittest.TestCase):
    """--export FILE: for an auditor given a ledger export."""

    def test_export_matches_stats(self):
        r = stats.verify_stats(load(STATS), KEYS, load(EXPORT))
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checks"]["head_hash_recomputed"], PASS)
        self.assertEqual(r["checks"]["export_published_totals_match"], PASS)
        self.assertEqual(cli.main(["stats", str(STATS), "--export", str(EXPORT), PK, "--offline"]), 0)

    def test_one_byte_in_the_export_fails(self):
        raw = EXPORT.read_bytes()
        target = b'"delta_micro": 100000'
        i = raw.index(target) + len(target) - 1
        bad = json.loads(raw[:i] + bytes([raw[i] ^ 0x01]) + raw[i + 1:])     # 100000 -> 100001
        self.assertFalse(ledger.verify_export(bad)["ok"])
        self.assertFalse(stats.verify_stats(load(STATS), KEYS, bad)["ok"])

    def test_every_row_and_field_mutated_fails(self):
        doc = load(EXPORT)
        for i, row in enumerate(doc["ledger"]):
            for k in row:
                with self.subTest(row=i, field=k):
                    d = copy.deepcopy(doc)
                    d["ledger"][i][k] = mutate(d["ledger"][i][k])
                    self.assertEqual(ledger.verify_export(d)["checks"]["head_hash_matches_chain"], FAIL)

    def test_reorder_drop_insert_fail(self):
        doc = load(EXPORT)
        d = copy.deepcopy(doc)
        d["ledger"][0], d["ledger"][1] = d["ledger"][1], d["ledger"][0]
        self.assertFalse(ledger.verify_export(d)["ok"])
        d = copy.deepcopy(doc)
        d["ledger"].pop(3)
        self.assertFalse(ledger.verify_export(d)["ok"])
        d = copy.deepcopy(doc)
        d["ledger"].insert(2, dict(d["ledger"][2]))
        self.assertFalse(ledger.verify_export(d)["ok"])


    def test_totals_that_are_not_stated_are_open_not_pass(self):
        doc, full = load(EXPORT), load(STATS)["stats"]
        self.assertEqual(ledger.verify_export(doc, load(STATS))["checks"]["published_totals_match"], PASS)
        for missing in full:
            with self.subTest(missing=missing):
                r = ledger.verify_export(doc, {k: v for k, v in full.items() if k != missing})
                self.assertEqual(r["checks"]["published_totals_match"], OPEN)
                self.assertIn(missing, r["notes"]["published_totals_match"])
        self.assertEqual(ledger.verify_export(doc, {})["checks"]["published_totals_match"], OPEN)
        self.assertEqual(ledger.verify_export(doc, {"txns": 4})["checks"]["published_totals_match"], FAIL)
        for totals, want in (({}, OPEN), ({"rows": 6}, OPEN), ({"rows": 7}, FAIL), (doc["totals"], PASS)):
            with self.subTest(totals=totals):
                self.assertEqual(ledger.verify_export({**doc, "totals": totals})["checks"]["stated_totals_match"], want)

    def test_an_export_with_no_rows_proves_no_balance(self):
        r = ledger.verify_export({"chain_tag": "t", "ledger": []})
        self.assertEqual((r["checks"]["every_txn_balances"], r["checks"]["ledger_total_is_zero"]), (OPEN, OPEN))


class Offline(unittest.TestCase):
    def test_offline_refuses_fetches(self):
        self.assertEqual(cli.main(["proof", "0" * 32, "--offline"]), 2)
        self.assertEqual(cli.main(["proof", "https://api.example.invalid/v1/proofs/x", "--offline"]), 2)
        self.assertEqual(cli.main(["stats", "--offline"]), 2)

    def test_console_entry_runs(self):
        r = subprocess.run([sys.executable, "-m", "gaents_verify.cli", "stats", str(STATS), PK, "--offline"],
                           capture_output=True, text=True, cwd=FIX.parent.parent)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(json.loads(r.stdout)["ok"])

    def test_fixtures_are_reproducible(self):
        before = {p.name: p.read_bytes() for p in FIX.iterdir()}
        subprocess.run([sys.executable, str(FIX.parent / "make_fixtures.py")], check=True)
        self.assertEqual(before, {p.name: p.read_bytes() for p in FIX.iterdir()})


@unittest.skipUnless(os.environ.get("GAENTS_VERIFY_LIVE") == "1", "live test: set GAENTS_VERIFY_LIVE=1 (and optionally "
                     "GAENTS_VERIFY_PROOF=<proof id>) to run against the live site")
class Live(unittest.TestCase):
    """Against the live site and the published key shipped in this package."""

    def test_live_stats(self):
        st = cli.fetch_json(f"{cli.SITE}/verify/stats.json", False)
        r = stats.verify_stats(st)
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["checks"]["signing_key_is_published"], PASS)

    def test_live_proof(self):
        pid = os.environ.get("GAENTS_VERIFY_PROOF", "e74f76e36295d6a4de007c4a40655a3d")   # the example on gaents.com/docs
        doc = cli.fetch_json(f"{cli.API}/proofs/{pid}", False)
        r = records.verify_proof(doc)
        self.assertTrue(r["ok"], r)
        self.assertEqual((r["checks"]["proof_id_matches_record"], r["checks"]["signature"]), (PASS, PASS))


class TestAskedFor(unittest.TestCase):
    """0.5.1: a genuine proof that is not the one asked for must fail (the API chooses what it sends back)."""
    def run_id(self, target, doc):
        import contextlib
        import io
        from unittest import mock
        out = io.StringIO()
        with mock.patch.object(cli, "fetch_json", return_value=doc), contextlib.redirect_stdout(out):
            code = cli.main(["proof", target, PK])
        return code, json.loads(out.getvalue())

    def test_another_genuine_proof_fails(self):
        doc = load(PROOF)
        own = (doc.get("proof") or doc)["proof_hex"]
        for t in (own, "https://api.gaents.com/v1/proofs/" + own + "?x=1"):
            code, res = self.run_id(t, doc)
            self.assertEqual((code, res["checks"]["is_the_proof_asked_for"]), (0, PASS), t)
        for t in ("f" * 32, "https://api.gaents.com/v1/proofs/" + "f" * 32):
            code, res = self.run_id(t, doc)
            self.assertEqual((code, res["ok"], res["checks"]["is_the_proof_asked_for"], res["checks"]["signature"]), (1, False, FAIL, PASS), t)
            self.assertIn(own, res["notes"]["is_the_proof_asked_for"])


if __name__ == "__main__":
    unittest.main()
