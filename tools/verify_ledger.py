#!/usr/bin/env python3
"""Independent verifier for the exported public ledger (FR-KG-02 section 9.7, FR-FOR-07 section 9.3).

Needs only the exported files (ledger-public/<chain>/) and the `cryptography` package. It does not import any
platform code, so anyone can check that:
  1. every event hash recomputes from its canonical envelope (RFC 8785 JCS),
  2. every signature verifies with the published key,
  3. every chain entry links to the previous one (hash chain),
  4. every payload matches its payload_hash,
  5. every revealed forecast/question record recomputes to its record_hash (salted commitment),
  6. every checkpoint's Merkle root (RFC 9162) matches the entries, its signature verifies, and it is
     consistent with the previous checkpoint (append-only),
  7. every external anchor (anchors/<seq>/, see tools/anchor_checkpoints.py) is for the exact signed checkpoint
     note: the OpenTimestamps proof commits to its SHA-256, and each RFC 3161 token verifies (openssl CLI).
     Confirming the Bitcoin attestation itself needs `ots verify` or https://opentimestamps.org.

Usage: python tools/verify_ledger.py ledger-public/public
"""
from __future__ import annotations

import hashlib
import json
import math
import sys
from decimal import Decimal
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


# ---- RFC 8785 (independent re-implementation) ----
def _num(x):
    if isinstance(x, int):
        return str(x)
    if x == 0:
        return "0"
    if x.is_integer() and abs(x) < 1e21:
        return format(Decimal(repr(x)), "f").split(".")[0]
    r = repr(x)
    if "e" in r:
        mant, exp = r.split("e")
        e = int(exp)
        if -7 < e < 21:
            s = format(Decimal(r), "f")
            return s.rstrip("0").rstrip(".") if "." in s else s
        return f"{mant}e{'+' if e > 0 else '-'}{abs(e)}"
    return r


def jcs(v) -> bytes:
    def enc(v):
        if v is None:
            return "null"
        if v is True:
            return "true"
        if v is False:
            return "false"
        if isinstance(v, (int, float)):
            if isinstance(v, float) and (math.isnan(v) or math.isinf(v)):
                raise ValueError("NaN")
            return _num(v)
        if isinstance(v, str):
            return json.dumps(v, ensure_ascii=False)
        if isinstance(v, list):
            return "[" + ",".join(enc(i) for i in v) + "]"
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + enc(v[k])
                              for k in sorted(v, key=lambda k: k.encode("utf-16-be"))) + "}"
    return enc(v).encode()


H = lambda b: hashlib.sha256(b).digest()  # noqa: E731


def mth(leaves):
    n = len(leaves)
    if n == 0:
        return H(b"")
    if n == 1:
        return H(b"\x00" + leaves[0])
    k = 1
    while k * 2 < n:
        k *= 2
    return H(b"\x01" + mth(leaves[:k]) + mth(leaves[k:]))


def verify_consistency(m, n, old, new, proof):
    if m == n:
        return old == new and not proof
    if m == 0:
        return True
    path = list(proof)
    if m & (m - 1) == 0:
        path.insert(0, old)
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = H(b"\x01" + c + fr), H(b"\x01" + c + sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = H(b"\x01" + sr + c)
        fn >>= 1
        sn >>= 1
    return fr == old and sr == new and sn == 0


def main(d: Path) -> int:
    chain = json.loads((d / "chain.json").read_text())
    keys = {k["key_id"]: Ed25519PublicKey.from_public_bytes(bytes.fromhex(k["public_key"])) for k in chain["keys"]}
    ck = chain["chain_key"]
    prev = bytes.fromhex(chain["genesis_hash"])
    errors, leaves, records = [], [], 0
    for i, line in enumerate((d / "events.jsonl").read_text().splitlines(), 1):
        e = json.loads(line)
        env = e["envelope"]
        eh = H(b"cg-event-v1\x00" + jcs({k: v for k, v in env.items() if k not in ("event_hash", "signature")}))
        if eh.hex() != e["event_hash"]:
            errors.append(f"{i}: event hash")
        try:
            keys[env["signer"]["key_id"]].verify(bytes.fromhex(e["signature"]), eh)
        except Exception:
            errors.append(f"{i}: signature")
        if e["prev_hash"] != prev.hex():
            errors.append(f"{i}: chain link")
        enh = H(b"cg-chain-v1\x00" + ck.encode() + i.to_bytes(8, "big") + prev + eh)
        if enh.hex() != e["entry_hash"]:
            errors.append(f"{i}: entry hash")
        if e["payload"] is not None and "sha256:" + H(jcs(e["payload"])).hex() != env["payload_hash"]:
            errors.append(f"{i}: payload hash")
        p = e["payload"] or {}
        if isinstance(p, dict) and "record" in p and "record_hash" in p:
            et = p.get("entry_type")
            if et == "forecast_revealed":
                et = "forecast_issued" if p["record"].get("version", 1) == 1 else "forecast_revised"
            rh = "sha256:" + H(b"cg-ledger-v1\x00" + et.encode() + b"\x00" + jcs(p["record"])).hex()
            if rh != p["record_hash"]:
                errors.append(f"{i}: record hash ({p.get('question_slug') or p['record'].get('slug')})")
            records += 1
        prev = enh
        leaves.append(enh)
    cps = sorted((d / "checkpoints").glob("*.json"))
    last = None
    for f in cps:
        c = json.loads(f.read_text())
        root = mth(leaves[:c["tree_size"]])
        if "sha256:" + root.hex() != c["root"] or f"root {c['root']}" not in c["signed_note"]:
            errors.append(f"checkpoint {c['checkpoint_seq']}: root")
        try:
            keys[c["key_id"]].verify(bytes.fromhex(c["signature"]), c["signed_note"].encode())
        except Exception:
            errors.append(f"checkpoint {c['checkpoint_seq']}: signature")
        if last and not verify_consistency(last["tree_size"], c["tree_size"], bytes.fromhex(last["root"][7:]), root,
                                           [bytes.fromhex(x) for x in c["consistency_proof"]]):
            errors.append(f"checkpoint {c['checkpoint_seq']}: not consistent with {last['checkpoint_seq']}")
        last = c
    covered = last["tree_size"] if last else 0
    anchors = []
    if (d / "anchors").exists():
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from anchor_checkpoints import verify_anchors  # noqa: PLC0415 - sibling standalone tool
        anchors, aerr = verify_anchors(d)
        errors += aerr
    print(json.dumps({"chain": ck, "events": len(leaves), "revealed_records_checked": records, "checkpoints": len(cps),
                      "covered_by_last_checkpoint": covered, "external_anchors": anchors, "ok": not errors,
                      "errors": errors[:20]}, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main(Path(sys.argv[1] if len(sys.argv) > 1 else "ledger-public/public")))
