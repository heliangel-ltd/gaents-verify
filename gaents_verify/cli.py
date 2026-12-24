#!/usr/bin/env python3
"""gaents-verify: check gaents signed proofs and the published totals.

  gaents-verify proof <proof id | proof.json | URL> [--input request.json] [--output response.bin] [--batch batch.json]
                [--stats stats.json] [--pubkey=B64] [--offline]
  gaents-verify stats [stats.json | URL] [--export ledger-export.json] [--pubkey=B64] [--offline]
  gaents-verify record receipt.json [--pubkey=B64]

A proof id (32 hex, the X-Proof header of your call) is fetched from GET https://api.gaents.com/v1/proofs/<id>; stats
with no file is fetched from https://gaents.com/verify/stats.json. Files are read as they are. --offline refuses every
network fetch. --batch FILE supplies a batch record and Merkle path ({"batch": {...}, "merkle_path": [...]}) when the
proof document does not carry them. --export FILE is for auditors who were given a ledger export: it recomputes the head
hash and totals and compares them with stats.json.

Checks are PASS, FAIL or OPEN (could not be made with what was given; "notes" says why). The signature is checked
against the keys shipped in this package, never against a key the server sends; --pubkey=B64 checks against that key
instead (use the = form: a key may start with "-"). Exit 0 = no check failed; 1 = a check failed; 2 = the input could
not be read or fetched.
"""
import argparse
import json
import os
import pathlib
import re
import sys
import urllib.request

from gaents_verify import __version__, keys, records, stats as stats_mod

COMMANDS = ("proof", "stats", "record")
SITE = os.environ.get("GAENTS_SITE", "https://gaents.com").rstrip("/")
API = os.environ.get("GAENTS_API", "https://api.gaents.com/v1").rstrip("/")
UA = {"User-Agent": f"gaents-verify/{__version__}", "Accept": "application/json"}
PROOF_ID = re.compile(r"[0-9a-f]{32}")


class Offline(ValueError):
    pass


def fetch_json(url, offline):
    if offline:
        raise Offline(f"--offline: not fetching {url}")
    with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=30) as r:
        return json.loads(r.read())


def load(target, offline, default_url=None):
    """(document, source) from a file, a URL, or (for a proof) a bare id."""
    if target is None:
        return fetch_json(default_url, offline), default_url
    if str(target).startswith(("http://", "https://")):
        return fetch_json(target, offline), target
    p = pathlib.Path(target)
    if not p.exists() and PROOF_ID.fullmatch(str(target)):
        url = f"{API}/proofs/{target}"
        return fetch_json(url, offline), url
    return json.loads(p.read_text()), str(p)


def asked_id(target):
    """The proof id a target names (a bare id, or a URL ending in /proofs/<id>); None for a file: it says itself what it is."""
    t = str(target)
    if t.startswith(("http://", "https://")):
        last = t.split("?", 1)[0].split("#", 1)[0].rstrip("/").rsplit("/", 2)
        return last[2] if len(last) == 3 and last[1] == "proofs" and PROOF_ID.fullmatch(last[2]) else None
    return t if PROOF_ID.fullmatch(t) and not pathlib.Path(t).exists() else None


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] not in COMMANDS and not argv[0].startswith("-"):
        argv.insert(0, "proof")                      # `gaents-verify <id or file>` = a proof
    ap = argparse.ArgumentParser(prog="gaents-verify", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", choices=COMMANDS)
    ap.add_argument("target", nargs="?", help="proof id, file or URL (stats: optional)")
    ap.add_argument("--input", help="your request body (JSON) to match against the proof")
    ap.add_argument("--output", help="your exact response bytes to match against the proof")
    ap.add_argument("--batch", help="a batch record and Merkle path for the proof: {\"batch\": {...}, \"merkle_path\": [...]}")
    ap.add_argument("--stats", help="a saved copy of stats.json (proof: to check the batch root is published)")
    ap.add_argument("--export", help="a ledger export you were given, to recompute the head hash (stats only)")
    ap.add_argument("--pubkey", help="check against this key instead of the published keys")
    ap.add_argument("--offline", action="store_true", help="never fetch anything over the network")
    a = ap.parse_intermixed_args(argv)              # options may come before the target (Python 3.10 too)
    ks = (a.pubkey,) if a.pubkey else keys.PUBLISHED_KEYS
    try:
        if a.command == "proof":
            if not a.target:
                raise ValueError("give a proof id, a proof file or a proof URL")
            doc, source = load(a.target, a.offline)
            extra = json.loads(pathlib.Path(a.batch).read_text()) if a.batch else {}
            has_batch = bool(extra.get("batch") or (isinstance(doc, dict) and doc.get("batch")))
            st, st_source = None, None
            if a.stats:
                st, st_source = load(a.stats, a.offline)
            elif has_batch and not a.offline:
                st, st_source = load(None, a.offline, f"{SITE}/verify/stats.json")
            inp = json.loads(pathlib.Path(a.input).read_text()) if a.input else None
            out = pathlib.Path(a.output).read_bytes() if a.output else None
            res = records.verify_proof(doc, ks, inp, out, extra.get("batch"), extra.get("merkle_path"), st)
            asked = asked_id(a.target)
            if asked:           # the API could answer with another receipt, however genuine: that is not the one you asked about
                got = (doc.get("proof") or doc) if isinstance(doc, dict) else {}
                got = got.get("proof_hex") if isinstance(got, dict) else None
                same = got == asked
                res["checks"] = {"is_the_proof_asked_for": records.PASS if same else records.FAIL, **res["checks"]}
                if not same:
                    res["ok"] = False
                    res.setdefault("notes", {})["is_the_proof_asked_for"] = f"asked for {asked}, got {got}"
            res.update(source=source, stats_source=st_source,
                       key_source="argument" if a.pubkey else "published keys in this package")
        elif a.command == "stats":
            st, source = load(a.target, a.offline, f"{SITE}/verify/stats.json")
            export = json.loads(pathlib.Path(a.export).read_text()) if a.export else None
            res = stats_mod.verify_stats(st, ks, export)
            res["source"] = source
        else:
            if not a.target:
                raise ValueError("give a record file")
            doc = json.loads(pathlib.Path(a.target).read_text())
            try:
                res = {"ok": True, "checks": {"signature": records.PASS}, "signed_by": records.verify_record(doc, ks)}
            except records.SignatureError as e:
                res = {"ok": False, "checks": {"signature": records.FAIL}, "notes": {"signature": str(e)}}
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as e:
        print(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}, indent=2))
        return 2
    print(json.dumps(res, indent=2))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
