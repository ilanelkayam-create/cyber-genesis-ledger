#!/usr/bin/env python3
"""External time anchoring for public ledger checkpoints (FR-FOR-07 + CG-MOAT-01 move M1).

The internal hash chain proves *integrity*; it cannot prove *when*. This tool puts each signed checkpoint
note (which commits to the Merkle root of every ledger entry so far) in front of parties outside our control:

  * OpenTimestamps (Bitcoin): `note.txt.ots`, pending at first, upgraded to a Bitcoin attestation within hours;
  * RFC 3161 time-stamp authorities: one `.tsr` per TSA (FreeTSA and DigiCert by default [A], see MV-02);
  * Internet Archive (optional): a Wayback snapshot of the public ledger page, when CG_PUBLIC_LEDGER_URL is set.
    The URL may hold a {seq:06d} placeholder, which is filled with each checkpoint's number.

The checkpoint format is not changed; proofs sit next to it in `anchors/<seq>/`:

  anchors/000002/note.txt          the checkpoint's signed_note, byte for byte (this is what is stamped)
  anchors/000002/note.txt.ots      OpenTimestamps proof
  anchors/000002/freetsa.tsr       RFC 3161 TimeStampResp
  anchors/000002/anchor.json       what was done, when, and each proof's status
  anchors/000002/rejected/         TSA replies that carried no time-stamp token (e.g. FreeTSA "rejection"),
                                   kept byte for byte as a record of the failed attempt; the TSA is asked again

A TSA can refuse a request (PKIStatus rejection/waiting, no token inside). That is an outage of the TSA, not a
problem with the ledger: the attempt is recorded as `rejected`, the reply is moved to rejected/, and the next
`stamp` run asks again. The verifier treats a refused reply as "pending retry", never as a valid stamp, and
still fails on any token that does not verify, on a proof whose hash differs from anchor.json, and on a proof
that anchor.json records as complete but that is missing.

Commands (run in CI on a schedule, see .github/workflows/anchor.yml; needs network):
  python tools/anchor_checkpoints.py stamp   ledger-public/public    # anchor checkpoints not yet anchored
  python tools/anchor_checkpoints.py upgrade ledger-public/public    # complete pending OpenTimestamps proofs
  python tools/anchor_checkpoints.py verify  ledger-public/public    # offline checks (also in verify_ledger.py)

Needs: Python 3.10+, `requests`, the `openssl` CLI, and `ots` (pip install opentimestamps-client).
It imports no platform code.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

TSAS = {  # [A] free TSAs; the paid/contracted choice is open item MV-02
    "freetsa": {"url": "https://freetsa.org/tsr", "ca": "https://freetsa.org/files/cacert.pem"},
    "digicert": {"url": "http://timestamp.digicert.com", "ca": None},  # root is in the public CA bundles
}
OTS_MAGIC = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94"
UA = os.environ.get("CG_USER_AGENT", "CyberGenesisBot/0.1 (ledger anchoring)")


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def checkpoints(d: Path) -> list[dict]:
    return [json.loads(f.read_text()) for f in sorted((d / "checkpoints").glob("*.json"))]


def adir(d: Path, seq: int) -> Path:
    return d / "anchors" / f"{seq:06d}"


def load_meta(a: Path) -> dict:
    f = a / "anchor.json"
    return json.loads(f.read_text()) if f.exists() else {}


def save_meta(a: Path, meta: dict) -> None:
    (a / "anchor.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")


# ---------------- RFC 3161 ----------------
def tsa_ca_file(d: Path, name: str) -> Path | None:
    cfg = TSAS[name]
    if not cfg["ca"]:
        for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
            if Path(p).exists():
                return Path(p)
        try:
            import certifi  # noqa: PLC0415
            return Path(certifi.where())
        except ImportError:
            return None
    f = d / "anchors" / "tsa" / name / "cacert.pem"
    if not f.exists():
        import requests  # noqa: PLC0415
        r = requests.get(cfg["ca"], timeout=30, headers={"User-Agent": UA})
        r.raise_for_status()
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(r.content)
    return f


def tsr_info(tsr: Path) -> dict:
    out = run(["openssl", "ts", "-reply", "-in", str(tsr), "-text"]).stdout
    m = re.search(r"Time stamp: (.+)", out)
    st = re.search(r"^Status: (.+?)\.?$", out, re.MULTILINE)
    desc = re.search(r"^Status description: (.+)$", out, re.MULTILINE)
    return {"gen_time": m.group(1).strip() if m else None,
            "pki_status": st.group(1).strip() if st else None,
            "status_text": desc.group(1).strip() if desc else None,
            "has_token": bool(re.search(r"^TST info:\s*\n(?!Not included)", out, re.MULTILINE))}


def tsr_refused(tsr: Path) -> bool:
    """True only for a well-formed TimeStampResp whose status is not granted and that holds no token
    (RFC 3161 section 2.4.2: rejection, waiting, revocationWarning without token...). Anything else that fails
    to verify is a real error."""
    i = tsr_info(tsr)
    return i["pki_status"] is not None and not i["pki_status"].startswith("Granted") and not i["has_token"]


def tsa_verify(d: Path, name: str, note: Path, tsr: Path) -> tuple[bool, str]:
    """Verify offline: the stored TSA root if we keep one, else the system CA bundle."""
    stored = d / "anchors" / "tsa" / name / "cacert.pem"
    ca = stored if stored.exists() else (tsa_ca_file(d, name) if TSAS.get(name, {}).get("ca") is None else None)
    cmd = ["openssl", "ts", "-verify", "-data", str(note), "-in", str(tsr)]
    if ca:
        cmd += ["-CAfile", str(ca)]
    r = run(cmd)
    txt = (r.stdout + r.stderr).strip()
    return r.returncode == 0 and "Verification: OK" in txt, (txt.splitlines()[-1] if txt else "")


def tsa_stamp(d: Path, name: str, note: Path, a: Path) -> dict:
    import requests  # noqa: PLC0415
    with tempfile.TemporaryDirectory() as t:
        tsq = Path(t) / "req.tsq"
        r = run(["openssl", "ts", "-query", "-data", str(note), "-sha256", "-cert", "-out", str(tsq)])
        if r.returncode:
            return {"status": "error", "error": r.stderr.strip()[:300]}
        resp = requests.post(TSAS[name]["url"], data=tsq.read_bytes(), timeout=60,
                             headers={"Content-Type": "application/timestamp-query", "User-Agent": UA})
        if resp.status_code != 200 or not resp.content:
            return {"status": "error", "error": f"HTTP {resp.status_code}", "at": now()}
        got = Path(t) / "resp.tsr"
        got.write_bytes(resp.content)
        if tsr_refused(got):  # the TSA said no: keep its reply as a record, never as a proof, and retry later
            info = tsr_info(got)
            when = now()
            rej = a / "rejected" / f"{name}-{when.replace(':', '')}.tsr"
            rej.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(got, rej)
            return {"status": "rejected", "url": TSAS[name]["url"], "at": when, "pki_status": info["pki_status"],
                    "status_text": info["status_text"], "reply": f"rejected/{rej.name}",
                    "reply_sha256": sha256_file(rej)}
        out = a / f"{name}.tsr"
        shutil.copy(got, out)
    if TSAS[name]["ca"]:
        tsa_ca_file(d, name)
    ok, msg = tsa_verify(d, name, note, out)
    info = tsr_info(out)
    return {"status": "complete" if ok else "unverified", "url": TSAS[name]["url"], "gen_time": info["gen_time"],
            "tsr_sha256": sha256_file(out), "verify": msg}


# ---------------- OpenTimestamps ----------------
def ots_digest(ots: Path) -> str | None:
    b = ots.read_bytes()
    if not b.startswith(OTS_MAGIC) or b[len(OTS_MAGIC)] != 0x01 or b[len(OTS_MAGIC) + 1] != 0x08:
        return None
    i = len(OTS_MAGIC) + 2
    return b[i:i + 32].hex()


def ots_status(ots: Path) -> str:
    r = run(["ots", "info", str(ots)])
    txt = r.stdout + r.stderr
    if "BitcoinBlockHeaderAttestation" in txt or "verify BitcoinBlockHeaderAttestation" in txt:
        return "complete"
    return "pending" if "PendingAttestation" in txt else "unknown"


def ots_stamp(note: Path) -> dict:
    if not shutil.which("ots"):
        return {"status": "error", "error": "ots client not installed"}
    r = run(["ots", "stamp", str(note)])
    ots = note.with_name(note.name + ".ots")
    if r.returncode or not ots.exists():
        return {"status": "error", "error": (r.stderr or r.stdout).strip()[-300:]}
    return {"status": ots_status(ots), "submitted_at": now(), "ots_sha256": sha256_file(ots)}


def ots_upgrade(ots: Path) -> str:
    run(["ots", "upgrade", str(ots)])
    bak = ots.with_name(ots.name + ".bak")
    if bak.exists():
        bak.unlink()
    return ots_status(ots)


# ---------------- Internet Archive ----------------
def archive(url: str) -> dict:
    import requests  # noqa: PLC0415
    try:
        live = requests.get(url, timeout=30, headers={"User-Agent": UA})
        if live.status_code != 200:  # not mirrored yet: try again on the next run, never archive a 404
            return {"status": "waiting", "http": live.status_code, "at": now()}
        r = requests.get("https://web.archive.org/save/" + url, timeout=120, headers={"User-Agent": UA})
        loc = r.headers.get("Content-Location") or r.url
        return {"status": "complete" if r.status_code < 400 else "error", "http": r.status_code,
                "snapshot": loc if "/web/" in loc else None, "at": now()}
    except Exception as e:  # noqa: BLE001
        return {"status": "error", "error": str(e)[:200], "at": now()}


# ---------------- commands ----------------
def cmd_stamp(d: Path) -> int:
    done = 0
    for c in checkpoints(d):
        a = adir(d, c["checkpoint_seq"])
        meta = load_meta(a)
        a.mkdir(parents=True, exist_ok=True)
        note = a / "note.txt"
        if not note.exists():
            note.write_bytes(c["signed_note"].encode())
        meta.setdefault("checkpoint_seq", c["checkpoint_seq"])
        meta.setdefault("tree_size", c["tree_size"])
        meta.setdefault("root", c["root"])
        meta.setdefault("stamped_object", "note.txt = signed_note of checkpoints/%06d.json" % c["checkpoint_seq"])
        meta["note_sha256"] = sha256_file(note)
        meta.setdefault("first_anchored_at", now())
        if meta.get("ots", {}).get("status") not in ("pending", "complete"):
            meta["ots"] = ots_stamp(note)
            done += 1
        tsa = meta.setdefault("tsa", {})
        for name in TSAS:
            prev = tsa.get(name, {})
            if prev.get("status") == "complete":
                continue
            if prev.get("status") == "unverified" and not tsr_refused(a / f"{name}.tsr"):
                continue  # a token that does not verify is left in place for a human to look at; verify fails on it
            old = a / f"{name}.tsr"
            if old.exists():  # an earlier refused reply: move it aside, byte for byte, before asking again
                rej = a / "rejected" / f"{name}-{(prev.get('at') or meta['first_anchored_at']).replace(':', '')}.tsr"
                rej.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(old), rej)
                prev = {**prev, "status": "rejected", "reply": f"rejected/{rej.name}", "reply_sha256": sha256_file(rej)}
                prev.pop("tsr_sha256", None)
            res = tsa_stamp(d, name, note, a)
            res["attempts"] = prev.get("attempts", 1 if prev else 0) + 1
            if prev.get("status") == "rejected":
                res["earlier_rejections"] = prev.get("earlier_rejections", []) + [
                    {k: prev[k] for k in ("at", "status_text", "reply", "reply_sha256") if k in prev}]
            tsa[name] = res
            done += 1
        url = os.environ.get("CG_PUBLIC_LEDGER_URL")
        if url and "{seq" in url:  # per-checkpoint page, e.g. .../ledger/checkpoints/{seq:06d}.json
            url = url.format(seq=c["checkpoint_seq"])
        if url and meta.get("archive", {}).get("status") != "complete":
            meta["archive"] = archive(url)
        elif not url:
            meta.setdefault("archive", {"status": "skipped", "reason": "ledger page not public yet (CG_PUBLIC_LEDGER_URL unset)"})
        save_meta(a, meta)
    print(json.dumps({"stamped_operations": done, "anchors": summary(d)}, indent=2))
    return 0


def cmd_upgrade(d: Path) -> int:
    for c in checkpoints(d):
        a = adir(d, c["checkpoint_seq"])
        ots = a / "note.txt.ots"
        meta = load_meta(a)
        if ots.exists() and meta.get("ots", {}).get("status") != "complete":
            st = ots_upgrade(ots)
            meta["ots"].update({"status": st, "checked_at": now(), "ots_sha256": sha256_file(ots)})
            if st == "complete":
                meta["ots"]["completed_at"] = now()
            save_meta(a, meta)
    print(json.dumps({"anchors": summary(d)}, indent=2))
    return 0


def verify_anchors(d: Path, use_openssl: bool = True) -> tuple[list[dict], list[str]]:
    """Offline checks: note.txt equals the checkpoint's signed note; the .ots proof commits to sha256(note.txt);
    each .tsr verifies against note.txt (needs the openssl CLI; skipped if absent)."""
    rows, errors = [], []
    have_ssl = use_openssl and shutil.which("openssl") is not None
    for c in checkpoints(d):
        a = adir(d, c["checkpoint_seq"])
        seq = c["checkpoint_seq"]
        if not a.exists():
            rows.append({"checkpoint_seq": seq, "anchored": False})
            continue
        note = a / "note.txt"
        meta = load_meta(a)
        row = {"checkpoint_seq": seq, "anchored": True, "first_anchored_at": meta.get("first_anchored_at")}
        if not note.exists() or note.read_bytes() != c["signed_note"].encode():
            errors.append(f"anchor {seq}: note.txt differs from the checkpoint's signed note")
        h = sha256_file(note) if note.exists() else None
        ots = a / "note.txt.ots"
        if ots.exists():
            if ots_digest(ots) != h:
                errors.append(f"anchor {seq}: OpenTimestamps proof is for a different digest")
            row["ots"] = meta.get("ots", {}).get("status", "present")
        tsa_meta = meta.get("tsa", {})
        for name, m in sorted(tsa_meta.items()):  # a proof recorded as complete must still be there, unchanged
            tsr = a / f"{name}.tsr"
            if m.get("status") == "complete":
                if not tsr.exists():
                    errors.append(f"anchor {seq}: {name} time-stamp recorded as complete but {tsr.name} is missing")
                elif m.get("tsr_sha256") and sha256_file(tsr) != m["tsr_sha256"]:
                    errors.append(f"anchor {seq}: {name} time-stamp differs from the hash in anchor.json")
        for tsr in sorted(a.glob("*.tsr")):
            name = tsr.stem
            if have_ssl:
                ok, msg = tsa_verify(d, name, note, tsr)
                if ok:
                    row[name] = tsr_info(tsr)["gen_time"]
                elif tsr_refused(tsr) and tsa_meta.get(name, {}).get("status") != "complete":
                    row[name] = "refused by TSA, retry pending"  # no token, so it proves nothing and claims nothing
                else:
                    errors.append(f"anchor {seq}: {name} time-stamp does not verify ({msg})")
                    row[name] = None
            else:
                row[name] = "present"
        for name, m in sorted(tsa_meta.items()):
            if m.get("status") in ("rejected", "error") and name not in row:
                row[name] = f"{m['status']}, retry pending"
        rows.append(row)
    return rows, errors


def summary(d: Path) -> list[dict]:
    return verify_anchors(d)[0]


def cmd_verify(d: Path) -> int:
    rows, errors = verify_anchors(d)
    print(json.dumps({"anchors": rows, "ok": not errors, "errors": errors}, indent=2))
    return 0 if not errors else 1


if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in ("stamp", "upgrade", "verify"):
        print(__doc__)
        sys.exit(2)
    target = Path(sys.argv[2] if len(sys.argv) > 2 else "ledger-public/public")
    sys.exit({"stamp": cmd_stamp, "upgrade": cmd_upgrade, "verify": cmd_verify}[sys.argv[1]](target))
