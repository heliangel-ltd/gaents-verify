# gaents-verify

`gaents-verify` checks on your own machine, without trusting us, that a [gaents](https://gaents.com) signed proof is ours and unaltered, and that the totals we publish add up.

| claim | n | checked | how to check |
|---|---|---|---|
| Offline test suite passes (made-up proofs signed with a throwaway key) | 43 tests, 103 subtests | 2026-12-24, Python 3.10-3.13, Linux | `python3 -m pytest -q` |
| A changed proof fails: one flipped bit, each field changed, a field added or dropped; same for batches and ledger exports | 7 tests, 68 subtests | 2026-12-24 | `python3 -m pytest -q -k "flip_one_byte or mutated or added_or_dropped or one_byte or batch_mutations or reorder"` |
| The live published totals pass every check that `stats.json` allows (6 PASS, 2 OPEN, 0 FAIL): 297,493 ledger rows, 148,736 transactions, 0 unbalanced, 721 batch roots | 1 run | 2026-12-24 04:31Z (stats computed 04:07Z) | `gaents-verify stats` |
| The two live tests (stats and one proof fetched from the API) pass | 2 tests | 2026-12-24 | `GAENTS_VERIFY_LIVE=1 python3 -m pytest -q` |

The public key is shipped in `gaents_verify/keys.py` and never taken from the server's reply. OPEN means a check cannot be
made from what is published (see below); the tool says so instead of passing it. A check with nothing to compare (a total that
is not stated, an export with no rows, a batch root listed without a signature) is OPEN too, never PASS.

## Reproduce in 3 commands

```
git clone https://github.com/heliangel-ltd/gaents-verify && cd gaents-verify
python3 -m pip install -e . pytest
python3 -m pytest -q && gaents-verify stats
```

## What it checks

- **Proofs:** every gaents call leaves a signed proof. `gaents-verify` checks the Ed25519 signature against our published
  public key (shipped in `gaents_verify/keys.py`, never taken from the server's reply), that the proof id matches the
  record and is the one you asked for, and, if you give them, that your own request and response are the ones it is about.
- **Totals:** [`gaents.com/verify/stats.json`](https://gaents.com/verify/stats.json) publishes the ledger totals, the head
  hash (a running hash over every ledger row) and the list of signed batch roots. `gaents-verify stats` checks that the books
  balance as stated, that the batch count matches the list, that every root is well formed and listed once, and that the
  signing key is the published one.

## Install

```
pip install git+https://github.com/heliangel-ltd/gaents-verify
```

Python 3.10+; one dependency, `cryptography`.

## Check a proof

The proof id is the `X-Proof` header of your call.

```
gaents-verify <proof id>                                     # fetches https://api.gaents.com/v1/proofs/<proof id>
gaents-verify <proof id> --input request.json --output response.bin
```

```
{
  "ok": true,
  "checks": {
    "proof_id_matches_record": "PASS",
    "signature": "PASS",
    "input_matches": "PASS",
    "output_matches": "PASS",
    "in_signed_batch": "OPEN",
    "batch_signature": "OPEN",
    "batch_root_published": "OPEN"
  },
  "notes": {
    "in_signed_batch": "The proof came without its batch record and Merkle path. ..."
  },
  ...
}
```

Each check is `PASS`, `FAIL` or `OPEN`. OPEN means the check could not be made with what was given, and `notes` says why
(for example no `--input`). Exit code 0 = no check failed, 1 = a check failed, 2 = the input could not be read or fetched.

**Batch inclusion is OPEN today.** Proofs are sealed into signed batches, and the batch roots are listed in `stats.json`.
The API serves a proof without its batch record and Merkle path, so the tool cannot show from the API alone that a proof
sits inside a published root; it says OPEN rather than PASS or FAIL. The proof id and signature checks do not depend on
it. If you were given the batch record and path, pass them and the tool checks the path, the batch signature and that the
root is in `stats.json` (with the batch record alone, the signature and the published root are checked and the path stays OPEN):

```
gaents-verify proof.json --batch batch.json                  # batch.json = {"batch": {...}, "merkle_path": [[hex, "L"|"R"], ...]}
```

## Check the published totals

```
gaents-verify stats                                          # fetches https://gaents.com/verify/stats.json
```

The ledger rows are not published, so the head hash cannot be recomputed from `stats.json` alone (OPEN). An auditor who
was given a ledger export file can recompute it, with the hash chain and the per-transaction totals:

```
gaents-verify stats stats.json --export ledger-export.json
```

## Other options

```
gaents-verify proof proof.json --offline                     # check a saved proof; never touch the network
gaents-verify record receipt.json                            # any signed gaents record (a JSON object with "sig")
```

`--pubkey=<key>` checks against that key instead of the published ones. `--stats stats.json` uses a saved copy of the
totals. `GAENTS_SITE` and `GAENTS_API` point the tool at another host.

## From Python

```python
from gaents_verify import verify_proof, verify_stats, verify_record, verify_export
verify_proof(doc)["ok"]
```

Sellers on gaents can check that a forwarded call really came through gaents with `verify_forward(headers, body,
{signer id: pinned key})`, which reads the `X-Gaents-*` headers (see `gaents_verify/records.py`). Any failure, a malformed header
included, raises `SignatureError`.

## Tests

```
python3 -m pytest -q
GAENTS_VERIFY_LIVE=1 python3 -m pytest -q          # also run the two checks against the live site
```

The offline tests use made-up proofs, a batch, a `stats.json` and a ledger export in the live shapes, signed with a
throwaway test key (`tests/make_fixtures.py` rebuilds them), plus mutants of each: every one-byte change must fail.

## Network

The tool fetches only what you ask it to check: `GET https://api.gaents.com/v1/proofs/<id>` for a proof id and
`GET https://gaents.com/verify/stats.json` for `stats` with no file. `--offline` refuses every fetch. It sends nothing else.

## Licence

MIT. Copyright (c) 2026 HELIANGEL LTD. See `LICENSE`.
