# Cyber Genesis public forecast ledger

This repository is the public record of the Cyber Genesis forecast ledger. Every forecast is committed before the event, signed, batched into a Merkle checkpoint, and time-stamped by parties outside our control. After the event it is scored against a pre-registered baseline. You can check all of it with the files here and one Python package. You do not need our platform code.

The repository is updated automatically after each daily ledger run (about 06:15 UTC) and after the evening proof upgrade (about 18:30 UTC). Do not open pull requests here: this is a read-only mirror, and changes go through the reviewed ledger-ops process described in `ledger-ops/README.md`.

## What is here

| Path | Contents |
|---|---|
| `ledger/events.jsonl` | Every public event, one per line: question records, forecasts (or their salted commitments until they are revealed), resolutions, scores, corrections and signer changes. |
| `ledger/chain.json` | Chain metadata and the published Ed25519 public keys. |
| `ledger/checkpoints/` | Signed RFC 9162 Merkle checkpoints, one per daily run. |
| `ledger/anchors/<seq>/` | External time-stamps for each checkpoint's signed note: OpenTimestamps (Bitcoin) and RFC 3161 tokens from FreeTSA and DigiCert. |
| `ledger-ops/` | Pre-registered scoring rules and the corrections log. Their SHA-256 hashes are on the chain. |
| `tools/verify_ledger.py` | Standalone verifier. It needs only `cryptography`. |
| `tools/verify_commitments.py` | Checks a private-forecast proof package from a Cyber Genesis customer against the `fc.commitment.batch` events in this ledger: nothing changed, nothing left out, nothing committed late. |
| `tools/anchor_checkpoints.py` | Creates, upgrades and checks the external anchors. |
| `tools/build_track_record.py` | Rebuilds the track record page from `ledger/` alone (standard library only), so you can check that every number on it comes from the chain. |
| `docs/index/` | The Cyber Predictions Accountability Index: published cyber predictions by other organisations, graded for whether they can be checked and scored against public evidence. Method in `ledger-ops/preregistrations/2026-11-28-accountability-index-method.md`. |
| `docs/track-record/` | The track record: days running, questions, forecasts locked before close, checkpoints with their anchors, scores against the pre-registered baselines once questions resolve, and the Index totals. `track-record.json` holds the same numbers. |
| `docs/verify/` | The ledger verifier in your browser: the open Go verifier compiled to WebAssembly. It runs the conformance self-test and checks a log folder or proof bundle you pick, with nothing uploaded. `manifest.json` gives the sha256 of the WebAssembly and how to rebuild it. |
| `docs/` | The public web console: forecasts, scores, checkpoints and an in-browser verifier. Open `docs/index.html`, or the GitHub Pages site of this repository when it is enabled. |

## Verify it yourself

```bash
git clone https://github.com/ilanelkayam-create/cyber-genesis-ledger
cd cyber-genesis-ledger
pip install -r requirements.txt
python tools/verify_ledger.py ledger
```

The verifier checks the following and prints `"ok": true` only if every check passes:

1. Every event hash recomputes from its canonical form (RFC 8785 JCS, domain-separated SHA-256).
2. Every signature verifies with a key published in `chain.json`.
3. Every event links to the previous one, so nothing was inserted, removed or reordered.
4. Every revealed forecast matches the salted commitment published earlier.
5. Every checkpoint's Merkle root matches its entries, its signature verifies, and it extends the previous checkpoint (append-only).
6. Every external time-stamp is for that exact signed checkpoint note. The RFC 3161 tokens are checked with `openssl ts -verify` when `openssl` is installed.

To confirm a Bitcoin attestation independently, run `ots verify ledger/anchors/000001/note.txt.ots` (from `pip install opentimestamps-client`), or upload the `.ots` file and `note.txt` to opentimestamps.org. A fresh proof shows as pending for a few hours until its Bitcoin block is confirmed.

The `verify` workflow in this repository runs the same check on GitHub's machines after every update and once a day.

## What the dates prove

A hash chain shows that a record was not changed, but not when it was made. The external time-stamps show that each checkpoint, and therefore every forecast in it, existed no later than the stamped time. The first external anchor is 28 Nov 2026, 15:38 UTC. The git history of this repository is a further, weaker record of when each checkpoint was published.

## Rules that cannot move after the fact

- Scoring and evaluation rules were pre-registered in `ledger-ops/preregistrations/` before any live question resolved. The first evaluation point is 23 Jan 2027 and the second is 29 May 2027.
- Forecasts published only as a commitment are revealed by day 25. A withdrawn forecast still counts.
- Corrections are appended to the public log and are never edited in place.
- Annulled questions are counted in a public ambiguity rate.

## Sources and notices

Questions resolve against public, machine-readable sources: the CISA Known Exploited Vulnerabilities catalog, FIRST EPSS, and MITRE ATT&CK® and ATLAS™ (© The MITRE Corporation, used under their terms). Forecasts are probabilistic statements about aggregate quantities. They are not assertions of fact and they do not name any vendor, product, threat actor or person.

## Private forecasts of customers

Customers can commit to private forecasts here without revealing them: an `fc.commitment.batch` event carries only an
unlinkable scope tag, sequence numbers and SHA-256 hashes. If a customer gives you a proof package, check it with

```bash
python tools/verify_ledger.py ledger
python tools/verify_commitments.py proof.json ledger
```
