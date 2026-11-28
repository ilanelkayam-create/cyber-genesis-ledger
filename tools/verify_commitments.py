#!/usr/bin/env python3
"""Independent verifier for a private-forecast commitment proof (FR-FOR-16, format cg-commitment-proof@1).

A design partner hands you `proof.json`. With it and the public ledger export (events.jsonl, the same directory
tools/verify_ledger.py checks) you can confirm, without any platform code:

  1. the scope tag is SHA-256("cg-scope-v1" 0 salt scope_id) for the salt and scope id in the package,
  2. every record recomputes to its record hash (RFC 8785 JCS + domain-separated SHA-256, as on the public ledger),
  3. every commitment recomputes from (tag, seq, kind, record hash),
  4. every commitment sits at its sequence number in a public fc.commitment.batch event for that tag,
  5. the package is complete: it reveals seq 1..N with no gap, and N is not below what was published,
  6. no forecast was committed after its resolution (sequence order), issued after its question closed, or
     published more than one daily batch cycle (26 h) after the question closed (each reported as LATE),
  7. each forecast and resolution points at a question that is in the package.

Run tools/verify_ledger.py on the ledger directory first: it checks the signatures, the hash chain and the
checkpoints that make the public events trustworthy.

Usage: python tools/verify_commitments.py proof.json ledger-public/public
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
import uuid
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_ledger import jcs  # noqa: E402  (independent RFC 8785 implementation, no platform code)


BATCH_GRACE = timedelta(hours=26)     # commitments are published once a day (daily job ~06:05 UTC)


def H(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def record_hash(entry_type: str, record: dict) -> str:
    return H(b"cg-ledger-v1\x00" + entry_type.encode() + b"\x00" + jcs(record))


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def main(proof_path: Path, ledger_dir: Path) -> int:
    pkg = json.loads(proof_path.read_text())
    errors, warnings, late = [], [], []
    if pkg.get("format") != "cg-commitment-proof@1":
        errors.append(f"unknown format {pkg.get('format')}")
    salt = base64.b64decode(pkg["scope_salt"])
    tag = H(b"cg-scope-v1\x00" + salt + uuid.UUID(pkg["scope_id"]).bytes)
    if tag != pkg["scope_tag"]:
        errors.append("scope tag does not recompute from the salt and scope id")
    published: dict[int, tuple[str, str]] = {}           # seq -> (commitment, batch occurred_at)
    max_pub = 0
    for line in (ledger_dir / "events.jsonl").open():
        e = json.loads(line)
        if e["envelope"]["event_type"] != "fc.commitment.batch" or (e.get("payload") or {}).get("scope_tag") != tag:
            continue
        pl = e["payload"]
        for i, c in enumerate(pl["commitments"]):
            published[pl["from_seq"] + i] = (c, e["envelope"]["occurred_at"])
        max_pub = max(max_pub, pl["to_seq"])
    items = sorted(pkg["items"], key=lambda i: i["seq"])
    seqs = [i["seq"] for i in items]
    if seqs != list(range(1, len(seqs) + 1)):
        errors.append("package is not complete: sequence numbers must run 1..N without gaps")
    if pkg.get("upto_seq") is not None and len(seqs) < pkg["upto_seq"]:
        errors.append(f"package declares upto_seq {pkg['upto_seq']} but reveals {len(seqs)} items")
    if len(seqs) < max_pub and pkg.get("upto_seq") is None:
        errors.append(f"package reveals {len(seqs)} items but {max_pub} are published for this tag")
    questions: dict[str, dict] = {}
    resolutions: dict[str, dict] = {}
    for it in items:
        kind = it["kind"]
        if kind == "padding":
            rh = H(b"cg-pad-v1\x00" + it["pad_nonce"].encode())
        elif kind == "close":
            rh = H(b"cg-pad-v1\x00" + ("close:" + pkg["scope_id"]).encode())
        else:
            rh = record_hash(it["entry_type"], it["record"])
        if rh != it["record_hash"]:
            errors.append(f"seq {it['seq']}: record does not recompute to its hash")
        c = H(b"cg-commit-v1\x00" + tag.encode() + it["seq"].to_bytes(8, "big") + kind.encode() + b"\x00" + rh.encode())
        if c != it["commitment"]:
            errors.append(f"seq {it['seq']}: commitment does not recompute")
        pub = published.get(it["seq"])
        if pub is None:
            warnings.append(f"seq {it['seq']}: not yet in the public ledger export")
        elif pub[0] != c:
            errors.append(f"seq {it['seq']}: public commitment differs (the record was changed after commitment)")
        it["_committed_at"] = pub[1] if pub else None
        if kind == "question":
            questions[rh] = it
        elif kind == "resolution":
            resolutions[it["record"]["question_record_hash"]] = it
    n_fc = 0
    for it in items:
        if it["kind"] not in ("forecast", "resolution"):
            continue
        qh = it["record"]["question_record_hash"]
        if qh not in questions:
            errors.append(f"seq {it['seq']}: its question is not in the package")
            continue
        if it["kind"] != "forecast":
            continue
        n_fc += 1
        q = questions[qh]["record"]
        at = it["_committed_at"] or it["record"]["issued_at"]
        r = resolutions.get(qh)
        if r and it["seq"] > r["seq"]:
            late.append({"seq": it["seq"], "why": "committed after the resolution (sequence order)"})
        if ts(it["record"]["issued_at"]) > ts(q["closes_at"]):
            late.append({"seq": it["seq"], "why": "issued after the question closed"})
        if ts(at) - ts(q["closes_at"]) > BATCH_GRACE:
            late.append({"seq": it["seq"], "why": "published more than one batch cycle after the question closed"})
    report = {"ok": not errors, "scope_tag": tag, "items": len(items), "published_for_tag": max_pub,
              "questions": len(questions), "forecasts": n_fc, "resolutions": len(resolutions),
              "late": late, "errors": errors, "warnings": warnings}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    sys.exit(main(Path(sys.argv[1]), Path(sys.argv[2])))
