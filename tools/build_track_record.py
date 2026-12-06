#!/usr/bin/env python3
"""Build the public Track Record page from the public ledger files alone (CG-MOAT-01: "copy the code, not the clock").

Usage: python tools/build_track_record.py LEDGER_DIR OUT_DIR [--index docs/index/index.json] [--repo owner/name]

LEDGER_DIR is the exported public chain (events.jsonl, chain.json, checkpoints/, anchors/), the same files that are in
`ledger/` of the public repository. The script needs only the Python standard library, so anyone can rerun it on a
clone of the public repository and get the same numbers. It writes OUT_DIR/index.html and OUT_DIR/track-record.json.

Scores are recomputed here from the revealed forecasts and the resolution events on the chain, with the rules in the
pre-registration of 28 Nov 2026: per question, the latest version of each series issued before the question closes;
Brier for binary, exact discrete CRPS for counts, closed-form CRPS for normal quantities, CRPS for beta shares;
skill = 1 - mean(platform) / mean(baseline) per family over the same resolved, non-annulled questions.
Only public ledger events are read. Internal sections (gap maps, tenants, admin) are never shown.
"""
from __future__ import annotations

import argparse
import html
import json
import math
import re
import statistics
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ai_labels  # AI Act Art. 50 marking (FR-PUB-04); published next to this tool

EPS = 1e-6
FAMILIES = {  # value_kind -> (family label, primary rule, secondary rule)
    "probability": ("Binary", "brier", "log"),
    "count_pmf": ("Count", "crps", "log"),
    "normal": ("Quantity", "crps", "log"),
    "beta": ("Share", "crps", None),
}


# question family from the slug: the prefix before the period, plus the period kind (day, week, month, quarter),
# plus "-ge" for threshold binaries. Stable across days, so skill can be reported per family.
_PERIOD = [(re.compile(r"^(.*?)-(\d{4}-\d{2}-\d{2})(-ge-\d+)?$"), "day"),
           (re.compile(r"^(.*?)-(\d{4}-w\d{2})(-ge-\d+)?$"), "week"),
           (re.compile(r"^(.*?)-(\d{4}-q\d)(-ge-\d+)?$"), "quarter"),
           (re.compile(r"^(.*?)-(\d{4}-\d{2})(-ge-\d+)?$"), "month")]


def family_id(slug: str) -> str:
    for rx, kind in _PERIOD:
        m = rx.match(slug)
        if m:
            base = re.sub(r"^d\d-", "", m.group(1))
            if kind == "day":
                kind = "" if re.search(r"(-day$|daily)", base) else "dated file"
            return base + (f" ({kind})" if kind else "") + (" ≥ threshold" if m.group(3) else "")
    return slug


# ---------------------------------------------------------------- scoring (pure Python twins of cg.forecast.scoring)
def brier(p: float, y: float) -> float:
    return (p - y) ** 2


def log_binary(p: float, y: float) -> float:
    p = min(max(p, EPS), 1 - EPS)
    return -(y * math.log(p) + (1 - y) * math.log(1 - p))


def crps_pmf(pmf: list[float], offset: int, y: int) -> float:
    tot = sum(pmf)
    lo, hi = min(offset, y), max(offset + len(pmf) - 1, y)
    s, cdf = 0.0, 0.0
    for k in range(lo, hi + 1):
        i = k - offset
        if 0 <= i < len(pmf):
            cdf += pmf[i] / tot
        elif i >= len(pmf):
            cdf = 1.0
        s += (cdf - (1.0 if k >= y else 0.0)) ** 2
    return s


def log_pmf(pmf: list[float], offset: int, y: int) -> float:
    i = y - offset
    p = pmf[i] / sum(pmf) if 0 <= i < len(pmf) else 0.0
    return -math.log(max(p, EPS))


def _phi(z: float) -> float:
    return math.exp(-z * z / 2) / math.sqrt(2 * math.pi)


def _Phi(z: float) -> float:
    return 0.5 * (1 + math.erf(z / math.sqrt(2)))


def crps_normal(mu: float, sigma: float, y: float) -> float:
    sigma = max(float(sigma), EPS)
    z = (y - mu) / sigma
    return sigma * (z * (2 * _Phi(z) - 1) + 2 * _phi(z) - 1 / math.sqrt(math.pi))


def log_normal(mu: float, sigma: float, y: float) -> float:
    sigma = max(float(sigma), EPS)
    return 0.5 * math.log(2 * math.pi * sigma * sigma) + (y - mu) ** 2 / (2 * sigma * sigma)


def _betacf(a: float, b: float, x: float) -> float:
    qab, qap, qam = a + b, a + 1, a - 1
    c, d = 1.0, 1 - qab * x / qap
    d = 1 / (d if abs(d) > 1e-300 else 1e-300)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        for aa in (m * (b - m) * x / ((qam + m2) * (a + m2)), -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))):
            d = 1 + aa * d
            d = 1 / (d if abs(d) > 1e-300 else 1e-300)
            c = 1 + aa / c
            c = c if abs(c) > 1e-300 else 1e-300
            h *= d * c
        if abs(d * c - 1) < 3e-14:
            break
    return h


def beta_cdf(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta I_x(a, b) by continued fraction (Numerical Recipes 6.4)."""
    if x <= 0:
        return 0.0
    if x >= 1:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log(1 - x))
    if x < (a + 1) / (a + b + 2):
        return front * _betacf(a, b, x) / a
    return 1 - front * _betacf(b, a, 1 - x) / b


def crps_beta(a: float, b: float, y: float, n: int = 2001) -> float:
    """Trapezoid rule on the same 2001-point grid as cg.forecast.scoring.crps_beta."""
    xs = [i / (n - 1) for i in range(n)]
    g = [(beta_cdf(x, a, b) - (1.0 if x >= y else 0.0)) ** 2 for x in xs]
    return sum((g[i] + g[i - 1]) / 2 * (xs[i] - xs[i - 1]) for i in range(1, n))


def score(value_kind: str, v: dict, y: float) -> dict:
    if value_kind == "probability":
        return {"brier": brier(v["p"], y), "log": log_binary(v["p"], y)}
    if value_kind == "count_pmf":
        yi = round(y)
        return {"crps": crps_pmf(v["pmf"], v["offset"], yi), "log": log_pmf(v["pmf"], v["offset"], yi)}
    if value_kind == "normal":
        return {"crps": crps_normal(v["mu"], v["sigma"], y), "log": log_normal(v["mu"], v["sigma"], y)}
    if value_kind == "beta":
        return {"crps": crps_beta(v["a"], v["b"], y)}
    return {}


# ---------------------------------------------------------------- helpers
def ts(s: str | None) -> datetime | None:
    if not s:
        return None
    s = s.strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        try:
            d = datetime.strptime(s.replace(" GMT", ""), "%b %d %H:%M:%S %Y").replace(tzinfo=UTC)
        except ValueError:
            return None
    return d if d.tzinfo else d.replace(tzinfo=UTC)


def iso(d: datetime | None) -> str | None:
    return d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


def note_time(signed_note: str) -> datetime | None:
    for line in signed_note.splitlines():
        if line.startswith("time "):
            return ts(line[5:])
    return None


def rnd(x, n=4):
    return None if x is None or (isinstance(x, float) and not math.isfinite(x)) else round(x, n)


# ---------------------------------------------------------------- build the data
def build(ledger: Path, index_path: Path | None = None, repo: str = "ilanelkayam-create/cyber-genesis-ledger",
          backtests_dir: Path | None = None) -> dict:
    chain = json.loads((ledger / "chain.json").read_text())
    events = [json.loads(line) for line in (ledger / "events.jsonl").read_text().splitlines() if line.strip()]
    cps = [json.loads(p.read_text()) for p in sorted((ledger / "checkpoints").glob("*.json"))]
    anchors = {}
    for p in sorted((ledger / "anchors").glob("*/anchor.json")):
        a = json.loads(p.read_text())
        anchors[int(a["checkpoint_seq"])] = a

    # checkpoints and the moment each one was first stamped outside our control
    checkpoints = []
    for c in cps:
        seq = int(c["checkpoint_seq"])
        a = anchors.get(seq, {})
        signed_at = note_time(c.get("signed_note", ""))
        anchored = ts(a.get("first_anchored_at"))
        tsa = {k: {"status": v.get("status"), "gen_time": iso(ts(v.get("gen_time")))} for k, v in (a.get("tsa") or {}).items()}
        d = f"{seq:06d}"
        checkpoints.append({
            "seq": seq, "tree_size": c["tree_size"], "prev_tree_size": c.get("prev_tree_size"), "root": c["root"],
            "key_id": c.get("key_id"), "signed_at": iso(signed_at), "anchored_at": iso(anchored),
            "note_sha256": a.get("note_sha256"), "bitcoin": (a.get("ots") or {}).get("status", "none"),
            "bitcoin_completed_at": (a.get("ots") or {}).get("completed_at"), "tsa": tsa,
            "archive": (a.get("archive") or {}).get("snapshot"),
            "files": {
                "checkpoint": f"https://github.com/{repo}/blob/main/ledger/checkpoints/{d}.json",
                "note": f"https://github.com/{repo}/blob/main/ledger/anchors/{d}/note.txt",
                "ots": f"https://github.com/{repo}/raw/main/ledger/anchors/{d}/note.txt.ots",
                "freetsa": f"https://github.com/{repo}/raw/main/ledger/anchors/{d}/freetsa.tsr",
                "digicert": f"https://github.com/{repo}/raw/main/ledger/anchors/{d}/digicert.tsr",
            },
        })

    def cp_of(chain_seq: int) -> dict | None:
        for c in checkpoints:
            if c["tree_size"] >= chain_seq:
                return c
        return None

    questions: dict[str, dict] = {}
    forecasts: list[dict] = []
    reveals: dict[str, dict] = {}
    resolutions: dict[str, dict] = {}
    corrections = 0
    commit_batches, commit_total = 0, 0
    by_day: dict[str, dict] = {}

    def bump(day: str, k: str):
        by_day.setdefault(day, {"events": 0, "questions": 0, "forecasts": 0, "resolved": 0})[k] += 1

    for e in events:
        env, p = e["envelope"], e["payload"]
        t, at = env["event_type"], ts(env["occurred_at"])
        day = at.date().isoformat()
        bump(day, "events")
        if t == "fc.question.published":
            r = p["record"]
            if r.get("mode", "live") != "live":
                continue
            questions[r["slug"]] = {"slug": r["slug"], "title": r.get("title"), "class": r.get("class"),
                                    "domain": r.get("domain"), "closes_at": ts(r.get("closes_at")),
                                    "resolves_at": ts(r.get("resolves_at")), "source": r.get("resolution_source"),
                                    "published_seq": e["chain_seq"], "published_at": at}
            bump(day, "questions")
        elif t == "fc.forecast_issued":
            forecasts.append({"slug": p["question_slug"], "series": p["series"], "version": p.get("version", 1),
                              "disclosure": p["disclosure"], "record_hash": p["record_hash"], "record": p.get("record"),
                              "chain_seq": e["chain_seq"], "logged_at": at})
            bump(day, "forecasts")
        elif t == "fc.forecast_revealed":
            reveals[p["record_hash"]] = {"record": p["record"], "at": at}
        elif t in ("fc.question.resolved", "fc.question.resolution_corrected"):
            resolutions[p["slug"]] = {"value": (p.get("outcome") or {}).get("value"), "ambiguous": bool(p.get("ambiguous")),
                                      "method": p.get("method", "human"), "at": at, "corrected": t.endswith("corrected"),
                                      "chain_seq": e["chain_seq"]}
            if t.endswith("corrected"):
                corrections += 1
            else:
                bump(day, "resolved")
        elif t == "fc.commitment.batch":
            commit_batches += 1
            commit_total += len(p.get("commitments") or [])

    for f in forecasts:
        if f["record"] is None and f["record_hash"] in reveals:
            f["record"], f["revealed_at"] = reveals[f["record_hash"]]["record"], reveals[f["record_hash"]]["at"]

    # lock-in: when each forecast was first anchored externally, against when its question closes
    leads, before_close, late, unanchored, issued_late = [], 0, 0, 0, 0
    for f in forecasts:
        q = questions.get(f["slug"])
        c = cp_of(f["chain_seq"])
        anchored = ts(c["anchored_at"]) if c else None
        f["anchored_at"] = anchored
        if not q or not q["closes_at"]:
            continue
        if anchored is None:
            unanchored += 1
            continue
        issued = ts((f["record"] or {}).get("issued_at")) or f["logged_at"]
        if issued > q["closes_at"]:
            issued_late += 1
        lead = (q["closes_at"] - anchored).total_seconds() / 86400
        leads.append(lead)
        if lead >= 0:
            before_close += 1
        else:
            late += 1

    # scoring
    per_question, fam, qfam = [], {}, {}
    annulled = 0
    for slug, res in sorted(resolutions.items(), key=lambda kv: kv[1]["at"]):
        q = questions.get(slug)
        if not q:
            continue
        row = {"slug": slug, "title": q["title"], "resolved_at": iso(res["at"]), "outcome": res["value"],
               "ambiguous": res["ambiguous"], "method": res["method"], "corrected": res["corrected"], "series": {}}
        if res["ambiguous"] or res["value"] is None:
            annulled += 1
            per_question.append(row)
            continue
        latest: dict[str, dict] = {}
        for f in forecasts:
            r = f["record"]
            if f["slug"] != slug or r is None:
                continue
            issued = ts(r.get("issued_at")) or f["logged_at"]
            if q["closes_at"] and issued > q["closes_at"]:
                continue
            if f["series"] not in latest or f["version"] > latest[f["series"]]["version"]:
                latest[f["series"]] = f
        for s, f in latest.items():
            vk = f["record"].get("value_kind")
            sc = score(vk, f["record"]["value"], float(res["value"]))
            issued = ts(f["record"].get("issued_at")) or f["logged_at"]
            row["series"][s] = {"value_kind": vk, **{k: rnd(v, 6) for k, v in sc.items()},
                                "anchored_at": iso(f["anchored_at"]), "version": f["version"],
                                "lead_hours": rnd((q["closes_at"] - issued).total_seconds() / 3600, 1)
                                if q["closes_at"] and issued else None}
        if not latest:
            row["winner"] = "not scored"
            row["note"] = "no forecast was issued before the question closed"
        pl, bl = row["series"].get("platform"), row["series"].get("baseline")
        if pl and bl and pl["value_kind"] == bl["value_kind"] and pl["value_kind"] in FAMILIES:
            label, rule, _ = FAMILIES[pl["value_kind"]]
            if pl.get(rule) is not None and bl.get(rule) is not None:
                fd = fam.setdefault(label, {"family": label, "rule": rule.upper() if rule == "crps" else rule.capitalize(),
                                            "n": 0, "platform": [], "baseline": [], "wins": 0})
                fd["n"] += 1
                fd["platform"].append(pl[rule])
                fd["baseline"].append(bl[rule])
                fd["wins"] += int(pl[rule] < bl[rule])
                row["family"], row["rule"] = label, rule
                row["winner"] = "platform" if pl[rule] < bl[rule] else ("tie" if pl[rule] == bl[rule] else "baseline")
                qf = qfam.setdefault(family_id(slug), {"family": family_id(slug), "rule": fd["rule"], "n": 0,
                                                       "platform": [], "baseline": [], "wins": 0, "leads": []})
                qf["n"] += 1
                qf["platform"].append(pl[rule])
                qf["baseline"].append(bl[rule])
                qf["wins"] += int(pl[rule] < bl[rule])
                if pl.get("lead_hours") is not None:
                    qf["leads"].append(pl["lead_hours"])
        per_question.append(row)

    families = []
    for label in ("Binary", "Count", "Quantity", "Share"):
        fd = fam.get(label)
        if not fd:
            continue
        mp, mb = statistics.fmean(fd["platform"]), statistics.fmean(fd["baseline"])
        families.append({"family": label, "rule": fd["rule"], "n": fd["n"], "platform_mean": rnd(mp, 6),
                         "baseline_mean": rnd(mb, 6), "skill": rnd(1 - mp / mb, 4) if mb else None,
                         "platform_better": fd["wins"], "ready_for_E1": fd["n"] >= 5})

    question_families = []
    for k in sorted(qfam):
        f = qfam[k]
        mp, mb = statistics.fmean(f["platform"]), statistics.fmean(f["baseline"])
        question_families.append({"family": k, "rule": f["rule"], "n": f["n"], "platform_mean": rnd(mp, 6),
                                  "baseline_mean": rnd(mb, 6), "skill": rnd(1 - mp / mb, 4) if mb else None,
                                  "platform_better": f["wins"],
                                  "median_lead_hours": rnd(statistics.median(f["leads"]), 1) if f["leads"] else None})
    backtests = load_backtests(backtests_dir, repo) if backtests_dir else []

    now = max([ts(c["signed_at"]) for c in checkpoints if c["signed_at"]] + [ts(e["envelope"]["occurred_at"]) for e in events[-1:]])
    first_anchor = min((ts(c["anchored_at"]) for c in checkpoints if c["anchored_at"]), default=None)
    upcoming = sorted((q for s, q in questions.items() if s not in resolutions and q["resolves_at"]),
                      key=lambda q: (q["resolves_at"], q["slug"]))
    by_series: dict[str, int] = {}
    for f in forecasts:
        by_series[f["series"]] = by_series.get(f["series"], 0) + 1

    # growth timeline (cumulative per UTC day), checkpoints by signing day
    days, cum = [], {"events": 0, "questions": 0, "forecasts": 0, "resolved": 0, "checkpoints": 0}
    cp_by_day: dict[str, int] = {}
    for c in checkpoints:
        if c["signed_at"]:
            d = c["signed_at"][:10]
            cp_by_day[d] = cp_by_day.get(d, 0) + 1
    if by_day:
        d0 = datetime.fromisoformat(min(list(by_day) + list(cp_by_day))).date()
        d1 = max(datetime.fromisoformat(max(list(by_day) + list(cp_by_day))).date(), now.date())
        d = d0
        while d <= d1:
            k = d.isoformat()
            for m in ("events", "questions", "forecasts", "resolved"):
                cum[m] += by_day.get(k, {}).get(m, 0)
            cum["checkpoints"] += cp_by_day.get(k, 0)
            days.append({"date": k, **cum})
            d += timedelta(days=1)

    index = None
    if index_path and index_path.exists():
        ix = json.loads(index_path.read_text())
        o = ix.get("overall", {})
        index = {"edition": ix.get("edition"), "as_of": ix.get("as_of"), "publishers": ix.get("publishers"),
                 "documents": ix.get("documents"), "predictions": o.get("n"), "grades": o.get("grades"),
                 "outcomes": o.get("outcomes"), "probability_stated": o.get("probability_stated"),
                 "resolvable_rate": (o.get("resolvable_rate") or {}).get("value"),
                 "specific_rate": (o.get("specific_rate") or {}).get("value"),
                 "hit_rate": o.get("hit_rate"), "assertion_brier": o.get("assertion_brier"),
                 "by_publisher_type": {k: v.get("n") for k, v in (ix.get("by_publisher_type") or {}).items()}}

    revealed = sum(1 for f in forecasts if f["record"] is not None)
    return {
        "format": "cg-track-record@1",
        "as_of": iso(now),
        "repository": repo,
        "chain": {"genesis_at": chain.get("created_at"), "genesis_hash": chain.get("genesis_hash"),
                  "first_external_anchor": iso(first_anchor),
                  "day": (now.date() - first_anchor.date()).days + 1 if first_anchor else None,
                  "keys": [{"key_id": k["key_id"], "purpose": k.get("purpose")} for k in chain.get("keys", [])]},
        "counts": {"events": len(events), "questions": len(questions), "forecasts": len(forecasts),
                   "forecasts_by_series": by_series, "revealed": revealed, "committed_unrevealed": len(forecasts) - revealed,
                   "checkpoints": len(checkpoints),
                   "checkpoints_bitcoin_confirmed": sum(1 for c in checkpoints if c["bitcoin"] == "complete"),
                   "resolved": len(resolutions), "annulled": annulled, "scored": len(resolutions) - annulled,
                   "corrections": corrections, "commitment_batches": commit_batches,
                   "private_commitments": commit_total},
        "lock_in": {"forecasts_checked": len(leads), "anchored_before_close": before_close,
                    "anchored_after_close": late, "not_yet_anchored": unanchored,
                    "issued_after_close": issued_late,
                    "median_lead_days": rnd(statistics.median(leads), 1) if leads else None,
                    "min_lead_days": rnd(min(leads), 2) if leads else None,
                    "max_lead_days": rnd(max(leads), 1) if leads else None},
        "ambiguity_rate": rnd(annulled / len(resolutions), 4) if resolutions else None,
        "families": families,
        "question_families": question_families,
        "backtests": backtests,
        "resolved_questions": per_question,
        "next_resolutions": [{"slug": q["slug"], "title": q["title"], "resolves_at": iso(q["resolves_at"]),
                              "closes_at": iso(q["closes_at"]), "source": q["source"]} for q in upcoming[:10]],
        "first_resolution_due": iso(upcoming[0]["resolves_at"]) if upcoming else None,
        "evaluation_points": [{"id": "E1", "date": "2027-01-23"}, {"id": "E2", "date": "2027-05-29"}],
        "checkpoints": checkpoints,
        "timeline": days,
        "accountability_index": index,
    }


def load_backtests(d: Path, repo: str) -> list[dict]:
    """Published backtest records (ledger-ops/backtests/*.json, cg-backtest@1). Hindcasts: shown apart, never scored
    with the live record. The summary's and the windows file's SHA-256 are recomputed here and must match."""
    import hashlib  # noqa: PLC0415
    out = []
    if not d.is_dir():
        return out
    for p in sorted(d.glob("*.json")):
        b = json.loads(p.read_text())
        if b.get("format") != "cg-backtest@1":
            continue
        w = d / b["windows_file"]
        wh = "sha256:" + hashlib.sha256(w.read_bytes()).hexdigest() if w.exists() else None
        tp = b.get("third_party") or {}
        out.append({
            "name": b["name"], "label": b["label"], "data_end": b["data_end"], "windows": b["windows"],
            "file_sha256": "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest(),
            "windows_sha256": b["windows_sha256"], "windows_hash_ok": wh == b["windows_sha256"],
            "files": {"summary": f"https://github.com/{repo}/blob/main/ledger-ops/backtests/{p.name}",
                      "windows": f"https://github.com/{repo}/blob/main/ledger-ops/backtests/{b['windows_file']}"},
            "families": [{k: f.get(k) for k in ("family", "rule", "model", "baseline", "horizon", "windows", "from", "to",
                                                "platform_mean", "baseline_mean", "skill", "skill_ci95",
                                                "platform_better", "strong_reference")} for f in b["families"]],
            "third_party": {k: tp.get(k) for k in ("label", "target_mismatch", "attribution", "predictions", "blocks",
                                                   "events", "kev_additions_not_in_file", "brier_epss",
                                                   "brier_climatology", "bss_vs_climatology", "auc_median",
                                                   "recall_top1pct", "recall_top10pct", "reliability")} if tp else None,
        })
    return out


# ---------------------------------------------------------------- render
def esc(x) -> str:
    return html.escape("" if x is None else str(x))


def fmt_dt(s: str | None, with_time=True) -> str:
    d = ts(s)
    if not d:
        return "—"
    return d.strftime("%-d %b %Y, %H:%M UTC") if with_time else d.strftime("%-d %b %Y")


def num(n) -> str:
    return "—" if n is None else f"{n:,}"


def small_multiple(days: list[dict], key: str, title: str) -> str:
    """One single-series step-area chart with native per-point tooltips. Single series: no legend; title names it."""
    W, H, L, R, T, B = 320, 150, 44, 12, 14, 26
    if not days:
        return ""
    vals = [d[key] for d in days]
    vmax = max(vals) or 1
    nice = 10 ** math.floor(math.log10(vmax)) if vmax >= 1 else 1
    top = math.ceil(vmax / nice) * nice
    n = len(days)
    xs = [L + (W - L - R) * (i / (n - 1) if n > 1 else 0.5) for i in range(n)]

    def y(v):
        return T + (H - T - B) * (1 - v / top)

    pts = " ".join(f"{xs[i]:.1f},{y(v):.1f}" for i, v in enumerate(vals))
    area = f"{xs[0]:.1f},{y(0):.1f} {pts} {xs[-1]:.1f},{y(0):.1f}"
    grid = "".join(f'<line x1="{L}" x2="{W - R}" y1="{y(top * f):.1f}" y2="{y(top * f):.1f}" class="g"/>'
                   f'<text x="{L - 6}" y="{y(top * f) + 4:.1f}" class="ax" text-anchor="end">{num(int(top * f)) if top * f >= 1 else f"{top * f:g}"}</text>'
                   for f in (0, 0.5, 1))
    step = max(1, n // 4)
    xl = "".join(f'<text x="{xs[i]:.1f}" y="{H - 8}" class="ax" text-anchor="middle">{esc(datetime.fromisoformat(days[i]["date"]).strftime("%-d %b"))}</text>'
                 for i in range(0, n, step))
    dots = "".join(f'<g class="pt"><circle cx="{xs[i]:.1f}" cy="{y(v):.1f}" r="12" class="hit"/>'
                   f'<circle cx="{xs[i]:.1f}" cy="{y(v):.1f}" r="4" class="dot"/>'
                   f'<title>{esc(datetime.fromisoformat(days[i]["date"]).strftime("%-d %b %Y"))}: {num(v)} {esc(title.lower())}</title></g>'
                   for i, v in enumerate(vals))
    return (f'<figure class="sm"><figcaption>{esc(title)} <b>{num(vals[-1])}</b></figcaption>'
            f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{esc(title)}, cumulative by day">{grid}'
            f'<polygon points="{area}" class="area"/><polyline points="{pts}" class="ln"/>{xl}{dots}</svg></figure>')


def _lead(h) -> str:
    return "—" if h is None else f"{h:g} h"


def _strong(ref) -> str:
    return "—" if not ref or ref.get("skill_vs_it") is None else f"{ref['skill_vs_it'] * 100:+.1f}%"


def render(d: dict) -> str:
    c, li, ch = d["counts"], d["lock_in"], d["chain"]
    repo = d["repository"]
    gh = f"https://github.com/{repo}"
    tiles = [
        ("Day", num(ch["day"]), f"since the first external anchor, {fmt_dt(ch['first_external_anchor'])}"),
        ("Questions", num(c["questions"]), "live, public, pre-registered resolution source"),
        ("Forecasts", num(c["forecasts"]),
         f"{num(c['forecasts_by_series'].get('platform', 0))} platform · {num(c['forecasts_by_series'].get('baseline', 0))} baseline"),
        ("Checkpoints", num(c["checkpoints"]), f"{num(c['checkpoints_bitcoin_confirmed'])} confirmed in Bitcoin"),
        ("Resolved", num(c["resolved"]), f"{num(c['scored'])} scored · {num(c['annulled'])} annulled"),
        ("Events", num(c["events"]), "signed, hash-chained, append-only"),
    ]
    tiles_html = "".join(f'<div class="tile"><div class="k">{esc(k)}</div><div class="v">{v}</div><div class="s">{esc(s)}</div></div>'
                         for k, v, s in tiles)

    # scores
    if d["families"]:
        rows = "".join(
            f'<tr><td>{esc(f["family"])}</td><td>{esc(f["rule"])}</td><td class="n">{f["n"]}</td>'
            f'<td class="n">{f["platform_mean"]:.4g}</td><td class="n">{f["baseline_mean"]:.4g}</td>'
            f'<td class="n {"pos" if (f["skill"] or 0) > 0 else "neg"}">{"+" if (f["skill"] or 0) > 0 else ""}{(f["skill"] or 0) * 100:.1f}%</td>'
            f'<td class="n">{f["platform_better"]} of {f["n"]}</td></tr>' for f in d["families"])
        scores_html = (f'<div class="tw"><table><thead><tr><th>Family</th><th>Rule</th><th class="n">Questions</th>'
                       f'<th class="n">Platform mean</th><th class="n">Baseline mean</th><th class="n">Skill</th>'
                       f'<th class="n">Platform better</th></tr></thead><tbody>{rows}</tbody></table></div>'
                       f'<p class="fine">Lower scores are better. Skill = 1 − platform mean ÷ baseline mean over the same questions; '
                       f'positive means the platform beat its pre-registered baseline. Families with fewer than 5 questions are '
                       f'shown but are not yet evaluated (E1 needs at least 5).</p>')
    else:
        due = d["first_resolution_due"]
        scores_html = (f'<div class="empty"><b>No question has resolved yet.</b> The first one is due '
                       f'{fmt_dt(due)}. Scores appear here automatically the morning after, recomputed from the chain. '
                       f'Every forecast that will be scored is already locked in the checkpoints below.</div>')

    if d.get("question_families"):
        qrows = "".join(
            f'<tr><td>{esc(f["family"])}</td><td>{esc(f["rule"])}</td><td class="n">{f["n"]}</td>'
            f'<td class="n {"pos" if (f["skill"] or 0) > 0 else "neg"}">{"+" if (f["skill"] or 0) > 0 else ""}{(f["skill"] or 0) * 100:.1f}%</td>'
            f'<td class="n">{f["platform_better"]} of {f["n"]}</td>'
            f'<td class="n">{_lead(f["median_lead_hours"])}</td></tr>'
            for f in d["question_families"])
        scores_html += (f'<h3>By question family</h3><div class="tw"><table><thead><tr><th>Family</th><th>Rule</th>'
                        f'<th class="n">Scored</th><th class="n">Skill</th><th class="n">Platform better</th>'
                        f'<th class="n">Median lead</th></tr></thead><tbody>{qrows}</tbody></table></div>'
                        f'<p class="fine">Lead = time from the scored (latest) platform version to the question close. '
                        f'Short-horizon families opened from 8 Dec 2026 are revised daily (pre-registration 2026-12-07); '
                        f'every earlier version stays on the chain.</p>')

    bt_html = ""
    for b in d.get("backtests") or []:
        def ci(x):
            return "—" if not x or x[0] is None else f"{x[0] * 100:+.0f}% to {x[1] * 100:+.0f}%"
        brows = "".join(
            f'<tr><td>{esc(f["family"])}<div class="sub">{esc(f["rule"])} · {esc(f["horizon"])}</div></td>'
            f'<td class="n">{num(f["windows"])}</td>'
            f'<td class="n {"pos" if (f["skill"] or 0) > 0 else "neg"}">{(f["skill"] or 0) * 100:+.1f}%</td>'
            f'<td class="n">{ci(f["skill_ci95"])}</td>'
            f'<td class="n">{_strong(f.get("strong_reference"))}</td></tr>'
            for f in b["families"])
        tp = b.get("third_party")
        tp_html = ""
        if tp:
            rel = "".join(f'<tr><td>{r["bin"][0]:g} to {r["bin"][1]:g}</td><td class="n">{num(r["n"])}</td>'
                          f'<td class="n">{r["mean_forecast"]:.4f}</td><td class="n">{r["observed_kev_rate"]:.6f}</td></tr>'
                          for r in tp["reliability"])
            tp_html = (f'<h3>Scoring others: FIRST EPSS against KEV listings</h3>'
                       f'<p class="note"><b>{esc(tp["label"])}</b> {esc(tp["target_mismatch"])}</p>'
                       f'<div class="tiles t4">'
                       f'<div class="tile"><div class="k">Predictions scored</div><div class="v">{num(tp["predictions"])}</div><div class="s">{num(tp["blocks"])} monthly 30-day blocks</div></div>'
                       f'<div class="tile"><div class="k">KEV listings in blocks</div><div class="v">{num(tp["events"])}</div><div class="s">+{num(tp["kev_additions_not_in_file"])} CVEs not yet scored by EPSS at block start</div></div>'
                       f'<div class="tile"><div class="k">Median AUC</div><div class="v">{tp["auc_median"]:.2f}</div><div class="s">ranking of listed vs not listed</div></div>'
                       f'<div class="tile"><div class="k">Listed CVEs in EPSS top 10%</div><div class="v">{tp["recall_top10pct"] * 100:.0f}%</div><div class="s">top 1%: {tp["recall_top1pct"] * 100:.0f}%</div></div></div>'
                       f'<details><summary>Reliability against the KEV proxy</summary><div class="tw"><table><thead><tr><th>EPSS bin</th>'
                       f'<th class="n">CVEs</th><th class="n">Mean EPSS</th><th class="n">Listed in KEV within 30 days</th></tr></thead>'
                       f'<tbody>{rel}</tbody></table></div></details>'
                       f'<p class="fine">Brier against the proxy: EPSS {tp["brier_epss"]:.5f}, climatology {tp["brier_climatology"]:.6f}. '
                       f'{esc(tp["attribution"])}</p>')
        bt_html += (f'<section><h2>Backtests</h2><p class="note"><b>{esc(b["label"])}</b></p>'
                    f'<p>Walk-forward replays of the live models on archived public data up to {esc(b["data_end"])}, with as-of '
                    f'data only, under section 4 of the 28 Nov 2026 rules. {num(b["windows"])} windows, every one published. '
                    f'Skill is against the same baseline the live questions publish; the last column is against a stronger '
                    f'reference where one was run.</p>'
                    f'<div class="tw"><table><thead><tr><th>Family</th><th class="n">Windows</th><th class="n">Skill</th>'
                    f'<th class="n">95% interval</th><th class="n">vs stronger ref.</th></tr></thead><tbody>{brows}</tbody></table></div>'
                    f'<p class="fine">Files: <a href="{esc(b["files"]["summary"])}">summary</a> ({esc(b["file_sha256"][:19])}…) · '
                    f'<a href="{esc(b["files"]["windows"])}">every window</a> ({esc(b["windows_sha256"][:19])}…, '
                    f'{"hash checked" if b["windows_hash_ok"] else "HASH MISMATCH"}). Both hashes are on the chain. '
                    f'Intervals: moving-block bootstrap.</p>{tp_html}</section>')

    resolved_rows = ""
    for r in d["resolved_questions"][-40:][::-1]:
        pl, bl = r["series"].get("platform", {}), r["series"].get("baseline", {})
        rule = r.get("rule")
        status = "annulled" if r["ambiguous"] else (r.get("winner") or "—")
        status_cls = status.replace(" ", "-")
        outcome = "—" if r["outcome"] is None else format(r["outcome"], "g")
        resolved_rows += (f'<tr><td>{esc(r["title"] or r["slug"])}<div class="slug">{esc(r["slug"])}</div></td>'
                          f'<td>{fmt_dt(r["resolved_at"], False)}</td><td class="n">{outcome}</td>'
                          f'<td class="n">{"—" if not rule or pl.get(rule) is None else f"{pl[rule]:.4g}"}</td>'
                          f'<td class="n">{"—" if not rule or bl.get(rule) is None else f"{bl[rule]:.4g}"}</td>'
                          f'<td><span class="tag t-{esc(status_cls)}">{esc(status)}</span></td></tr>')
    resolved_html = (f'<details><summary>Every resolved question ({len(d["resolved_questions"])})</summary><div class="tw"><table>'
                     f'<thead><tr><th>Question</th><th>Resolved</th><th class="n">Outcome</th><th class="n">Platform</th>'
                     f'<th class="n">Baseline</th><th>Better</th></tr></thead><tbody>{resolved_rows}</tbody></table></div></details>'
                     if d["resolved_questions"] else "")

    upcoming = "".join(f'<tr><td>{esc(q["title"])}<div class="slug">{esc(q["slug"])}</div></td>'
                       f'<td>{fmt_dt(q["closes_at"], False)}</td><td>{fmt_dt(q["resolves_at"], False)}</td><td>{esc(q["source"])}</td></tr>'
                       for q in d["next_resolutions"])

    def badge(st):
        cls = {"complete": "ok", "pending": "pend"}.get(st or "", "none")
        return f'<span class="tag t-{cls}">{esc(st or "none")}</span>'

    cp_rows = "".join(
        f'<tr><td class="n">{x["seq"]}</td><td>{fmt_dt(x["signed_at"])}</td><td class="n">{num(x["tree_size"])}</td>'
        f'<td><code title="{esc(x["root"])}">{esc(x["root"][7:19])}…</code></td>'
        f'<td>{fmt_dt(x["anchored_at"])}</td><td>{badge(x["bitcoin"])}</td>'
        f'<td>{badge((x["tsa"].get("freetsa") or {}).get("status"))} {badge((x["tsa"].get("digicert") or {}).get("status"))}</td>'
        f'<td class="files"><a href="{esc(x["files"]["checkpoint"])}">checkpoint</a> · <a href="{esc(x["files"]["note"])}">note</a> · '
        f'<a href="{esc(x["files"]["ots"])}">.ots</a> · <a href="{esc(x["files"]["freetsa"])}">FreeTSA</a> · '
        f'<a href="{esc(x["files"]["digicert"])}">DigiCert</a>'
        + (f' · <a href="{esc(x["archive"])}">archive</a>' if x["archive"] else "") + '</td></tr>'
        for x in d["checkpoints"][::-1])

    charts = "".join(small_multiple(d["timeline"], k, t) for k, t in
                     (("questions", "Questions"), ("forecasts", "Forecasts"), ("checkpoints", "Checkpoints"),
                      ("resolved", "Resolved"), ("events", "Events")))
    tl_rows = "".join(f'<tr><td>{esc(x["date"])}</td><td class="n">{num(x["questions"])}</td><td class="n">{num(x["forecasts"])}</td>'
                      f'<td class="n">{num(x["checkpoints"])}</td><td class="n">{num(x["resolved"])}</td><td class="n">{num(x["events"])}</td></tr>'
                      for x in d["timeline"])

    ix = d["accountability_index"]
    if ix:
        g = ix.get("grades") or {}
        o = ix.get("outcomes") or {}
        hr = ix.get("hit_rate") or {}
        ab = ix.get("assertion_brier") or {}
        ix_html = (
            f'<div class="tiles t4">'
            f'<div class="tile"><div class="k">Predictions graded</div><div class="v">{num(ix["predictions"])}</div><div class="s">from {num(ix["publishers"])} publishers, {num(ix["documents"])} documents</div></div>'
            f'<div class="tile"><div class="k">Checkable</div><div class="v">{(ix["resolvable_rate"] or 0) * 100:.0f}%</div><div class="s">could be resolved against public evidence</div></div>'
            f'<div class="tile"><div class="k">Stated a probability</div><div class="v">{num(ix["probability_stated"])}</div><div class="s">of {num(ix["predictions"])}</div></div>'
            f'<div class="tile"><div class="k">Hit rate</div><div class="v">{(hr.get("value") or 0) * 100:.0f}%</div><div class="s">of {num(hr.get("n"))} assessed · Brier {ab.get("value", 0):.3f}</div></div></div>'
            f'<p class="fine">Grades: R2 (specific and checkable) {num(g.get("R2", 0))}, R1 (checkable in part) {num(g.get("R1", 0))}, '
            f'R0 (cannot be checked) {num(g.get("R0", 0))}. Outcomes: correct {num(o.get("correct", 0))}, partly correct '
            f'{num(o.get("partly_correct", 0))}, incorrect {num(o.get("incorrect", 0))}, still open {num(o.get("open", 0))}, '
            f'undetermined {num(o.get("undetermined", 0))}. Publishers are anonymised (edition {esc(ix["edition"])}, as of {esc(ix["as_of"])}). '
            f'<a href="../index/">Open the Index</a>.</p>')
    else:
        ix_html = '<p class="fine">The Accountability Index is not published in this build.</p>'

    keys = ", ".join(esc(k["key_id"]) for k in ch["keys"])
    style = STYLE
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber Genesis Track Record</title>
<meta name="description" content="Every Cyber Genesis forecast, locked before the outcome and scored after it. Rebuilt daily from the public ledger.">
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&family=Space+Grotesk:wght@500;600&display=swap" rel="stylesheet">
<style>{style}</style></head>
<body>
<header class="band"><div class="wrap">
  <nav><a href="../">Console</a><a href="../index/">Accountability Index</a><a href="{gh}">Repository</a><a href="track-record.json">JSON</a></nav>
  <h1>Track record</h1>
  <p class="lede">Every forecast is written to a signed, append-only ledger and time-stamped by Bitcoin and two independent
  time-stamping authorities. Only a forecast issued before its question closes is scored. After the outcome, it is scored against a baseline fixed in advance.
  Anyone can copy our code. Nobody can copy these dates.</p>
  <p class="asof">Rebuilt from the public ledger at {fmt_dt(d["as_of"])} · chain started {fmt_dt(ch["genesis_at"])}</p>
</div></header>
<main class="wrap">
<section><div class="tiles">{tiles_html}</div></section>

<section><h2>Locked before the outcome</h2>
<p>Each forecast sits in a checkpoint whose signed note was stamped outside our control. A stamp is proof that the
forecast existed at that moment, so it cannot have been written after the result was known.</p>
<div class="tiles t4">
<div class="tile"><div class="k">Anchored before close</div><div class="v ok">{num(li["anchored_before_close"])}</div><div class="s">of {num(li["forecasts_checked"])} forecasts</div></div>
<div class="tile"><div class="k">Anchored after close</div><div class="v">{num(li["anchored_after_close"])}</div><div class="s">{num(li["issued_after_close"])} of them also issued after close: not scored</div></div>
<div class="tile"><div class="k">Median lead</div><div class="v">{"—" if li["median_lead_days"] is None else f'{li["median_lead_days"]:g} d'}</div><div class="s">from anchor to question close</div></div>
<div class="tile"><div class="k">Hash only, not yet revealed</div><div class="v">{num(c["committed_unrevealed"])}</div><div class="s">revealed by day 25, scored like the rest</div></div>
</div>
<p class="fine">Under the pre-registered rule only a forecast issued before its question closes is scored. A forecast
issued after close stays on the chain and is counted here, but it never enters a score. {num(c["private_commitments"])} private customer forecasts are committed in {num(c["commitment_batches"])} public batches (hashes only, no customer named). Waiting for their first anchor: {num(li["not_yet_anchored"])}.</p>
</section>

<section><h2>Scores</h2>{scores_html}{resolved_html}
<p class="fine">Evaluation points fixed on 28 Nov 2026: E1 on 23 Jan 2027 and E2 on 29 May 2027. A family with negative
skill is shown as it is. Ambiguity rate: {"—" if d["ambiguity_rate"] is None else f'{d["ambiguity_rate"] * 100:.1f}%'} · corrections appended: {num(c["corrections"])}.</p>
<h3>Next to resolve</h3>
<div class="tw"><table><thead><tr><th>Question</th><th>Closes</th><th>Resolves</th><th>Source</th></tr></thead><tbody>{upcoming}</tbody></table></div>
</section>

{bt_html}

<section><h2>Growth</h2><p class="fine">Cumulative totals by UTC day. Hover a point for its value.</p>
<div class="grid">{charts}</div>
<details><summary>Table view</summary><div class="tw"><table><thead><tr><th>Date</th><th class="n">Questions</th><th class="n">Forecasts</th>
<th class="n">Checkpoints</th><th class="n">Resolved</th><th class="n">Events</th></tr></thead><tbody>{tl_rows}</tbody></table></div></details>
</section>

<section><h2>Checkpoints and anchors</h2>
<p>Each checkpoint is an RFC 9162 Merkle tree head over every event so far, signed with Ed25519, and each one extends the
one before it. Its signed note is stamped by OpenTimestamps (Bitcoin), FreeTSA and DigiCert, and archived by the Internet Archive.</p>
<div class="tw"><table class="cp"><thead><tr><th class="n">#</th><th>Signed</th><th class="n">Events</th><th>Root</th><th>First anchored</th>
<th>Bitcoin</th><th>RFC 3161</th><th>Files</th></tr></thead><tbody>{cp_rows}</tbody></table></div>
<p class="fine">Signing keys published in <a href="{gh}/blob/main/ledger/chain.json">chain.json</a>: {keys}. Genesis hash <code>{esc(ch["genesis_hash"])}</code>.</p>
</section>

<section><h2>Check it yourself</h2>
<p>You need nothing from us beyond the public repository. These steps work on any machine with Python 3.</p>
<ol class="steps">
<li><b>Verify the whole chain.</b> Hashes, signatures, links, revealed commitments, Merkle roots, append-only checkpoints and stamps.
<pre>git clone {gh}
cd {esc(repo.split("/")[1])}
pip install -r requirements.txt
python tools/verify_ledger.py ledger     # prints "ok": true</pre></li>
<li><b>Check the Bitcoin time-stamp</b> of any checkpoint, for example the first:
<pre>pip install opentimestamps-client
ots verify ledger/anchors/000001/note.txt.ots</pre>
Or upload <code>note.txt.ots</code> and <code>note.txt</code> at opentimestamps.org.</li>
<li><b>Check an RFC 3161 token</b> with OpenSSL. FreeTSA's root certificate is kept in <code>ledger/anchors/tsa/</code>;
DigiCert chains to your system's trusted roots.
<pre>openssl ts -verify -data ledger/anchors/000001/note.txt \\
  -in ledger/anchors/000001/freetsa.tsr -CAfile ledger/anchors/tsa/freetsa/cacert.pem
openssl ts -verify -data ledger/anchors/000001/note.txt \\
  -in ledger/anchors/000001/digicert.tsr -CAfile /etc/ssl/certs/ca-certificates.crt</pre></li>
<li><b>Recompute this page.</b> Every number here comes from the ledger files alone:
<pre>python tools/build_track_record.py ledger /tmp/track-record --index docs/index/index.json
cmp /tmp/track-record/track-record.json docs/track-record/track-record.json &amp;&amp; echo identical</pre></li>
</ol>
<p class="fine">The <a href="{gh}/actions">verify workflow</a> in the public repository runs the same check on GitHub's machines after every update and once a day. The console also has an <a href="../#verify">in-browser verifier</a>.</p>
</section>

<section><h2>Other forecasters, graded the same way</h2>
<p>The Cyber Predictions Accountability Index grades published cyber predictions by other organisations for whether they
can be checked at all, and scores the ones that can.</p>{ix_html}</section>
</main>
<footer class="wrap fine">Forecasts are probabilistic statements about aggregate quantities from public sources (CISA KEV, FIRST EPSS,
MITRE ATT&amp;CK® and ATLAS™). They name no vendor, product, threat actor or person. Rules: <a href="{gh}/tree/main/ledger-ops/preregistrations">pre-registrations</a>
· <a href="{gh}/tree/main/ledger-ops">corrections log</a>. Updated automatically after each daily ledger run (about 06:15 UTC).</footer>
</body></html>
"""


STYLE = """
:root{--bg:#f5f7f8;--surface:#fff;--sunk:#eef2f4;--ink:#14212b;--muted:#5b6b77;--line:#dde4e8;--accent:#0b6b8a;--accent-soft:#e2f0f5;
--seal:#1d7a52;--seal-soft:#e3f3ea;--warn:#9a5b06;--warn-soft:#fbf0dc;--bad:#a63a2a;--bad-soft:#f8e4e0;--band:#13232e;--band-ink:#e8f1f5;
--band-muted:#9fb4c0;--band-line:#2c4452;color-scheme:light;
--f-d:"Space Grotesk",ui-sans-serif,system-ui,sans-serif;--f-b:"IBM Plex Sans",ui-sans-serif,system-ui,sans-serif;--f-m:"IBM Plex Mono",ui-monospace,Menlo,monospace}
@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0f171d;--surface:#152129;--sunk:#111c23;--ink:#e3ebef;--muted:#93a6b2;
--line:#26353f;--accent:#5bb8d6;--accent-soft:#173341;--seal:#5cc795;--seal-soft:#16352a;--warn:#e0a450;--warn-soft:#3a2b14;--bad:#ef8a78;
--bad-soft:#3d1f1a;--band:#0a1217;--band-line:#22343e;--band-muted:#8aa1ae;color-scheme:dark}}
:root[data-theme="dark"]{--bg:#0f171d;--surface:#152129;--sunk:#111c23;--ink:#e3ebef;--muted:#93a6b2;--line:#26353f;--accent:#5bb8d6;
--accent-soft:#173341;--seal:#5cc795;--seal-soft:#16352a;--warn:#e0a450;--warn-soft:#3a2b14;--bad:#ef8a78;--bad-soft:#3d1f1a;--band:#0a1217;
--band-line:#22343e;--band-muted:#8aa1ae;color-scheme:dark}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 var(--f-b)}
.wrap{max-width:1080px;margin:0 auto;padding:0 16px}
a{color:var(--accent)}code,pre{font-family:var(--f-m);font-size:13px}p code{word-break:break-all}
.band{background:var(--band);color:var(--band-ink);padding:18px 0 28px;border-bottom:1px solid var(--band-line)}
.band nav{display:flex;flex-wrap:wrap;gap:4px 18px;font-size:14px;margin-bottom:22px}.band nav a{color:var(--band-muted);text-decoration:none}
.band nav a:hover{color:var(--band-ink)}
h1{font:600 34px/1.15 var(--f-d);margin:0 0 10px;letter-spacing:-.01em}
.lede{max-width:720px;font-size:16px;margin:0 0 10px}.asof{color:var(--band-muted);font-size:13px;margin:0}
h2{font:600 22px/1.25 var(--f-d);margin:0 0 8px}h3{font:600 16px/1.3 var(--f-d);margin:22px 0 8px}
section{padding:28px 0;border-bottom:1px solid var(--line)}section>p{max-width:760px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:12px}
.tiles.t4{grid-template-columns:repeat(auto-fill,minmax(200px,1fr));margin:14px 0}
.tile{background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--muted);font-size:13px}.tile .v{font:600 30px/1.2 var(--f-d);margin:4px 0;font-variant-numeric:tabular-nums}
.tile .v.ok{color:var(--seal)}.tile .s{color:var(--muted);font-size:12.5px}
.fine{color:var(--muted);font-size:13px}
.tw{overflow-x:auto;background:var(--surface);border:1px solid var(--line);border-radius:10px;margin:10px 0}
table{border-collapse:collapse;width:100%;font-size:13.5px}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--muted);font-weight:500;background:var(--sunk);white-space:nowrap}tr:last-child td{border-bottom:0}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.pos{color:var(--seal);font-weight:600}td.neg{color:var(--bad);font-weight:600}
.slug{color:var(--muted);font:12px var(--f-m);margin-top:2px;word-break:break-all}
.cp td{white-space:nowrap}.cp td.files{white-space:normal;min-width:220px}
.tag{display:inline-block;font-size:12px;padding:1px 8px;border-radius:99px;background:var(--sunk);color:var(--muted)}
.t-ok,.t-platform{background:var(--seal-soft);color:var(--seal)}.t-pend{background:var(--warn-soft);color:var(--warn)}
.t-baseline{background:var(--bad-soft);color:var(--bad)}
.empty{background:var(--accent-soft);border-radius:10px;padding:14px 16px;max-width:760px}
.sub{font-size:12px;color:var(--muted);margin-top:2px}
.note{border-left:3px solid var(--accent);background:var(--accent-soft);padding:10px 14px;border-radius:0 8px 8px 0;max-width:820px}
details{margin:10px 0;max-width:100%;overflow:hidden}.tw{max-width:100%}summary{cursor:pointer;color:var(--accent);font-size:14px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:12px;margin-top:10px}
.sm{margin:0;background:var(--surface);border:1px solid var(--line);border-radius:10px;padding:12px 12px 4px}
.sm figcaption{font-size:13px;color:var(--muted);display:flex;justify-content:space-between}.sm figcaption b{color:var(--ink);font-weight:600}
.sm svg{width:100%;height:auto;display:block}
.sm .g{stroke:var(--line);stroke-width:1}.sm .ax{fill:var(--muted);font:10.5px var(--f-b)}
.sm .ln{fill:none;stroke:var(--accent);stroke-width:2;stroke-linejoin:round}.sm .area{fill:var(--accent-soft)}
.sm .dot{fill:var(--accent);stroke:var(--surface);stroke-width:2}.sm .hit{fill:transparent}
.sm .pt:hover .dot{r:6}
.steps{padding-left:20px;max-width:820px}.steps li{margin-bottom:14px}
pre{background:var(--sunk);border:1px solid var(--line);border-radius:8px;padding:10px 12px;overflow-x:auto;margin:6px 0}
footer{padding:22px 16px 40px}
@media (max-width:560px){h1{font-size:28px}.tile .v{font-size:26px}}
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("ledger", type=Path)
    ap.add_argument("out", type=Path)
    ap.add_argument("--index", type=Path, default=None, help="public Accountability Index index.json")
    ap.add_argument("--repo", default="ilanelkayam-create/cyber-genesis-ledger")
    ap.add_argument("--backtests", type=Path, default=None, help="ledger-ops/backtests (published hindcasts)")
    a = ap.parse_args()
    d = build(a.ledger, a.index, a.repo, a.backtests)
    a.out.mkdir(parents=True, exist_ok=True)
    d["ai_content"] = ai_labels.record("track-record", "track-record/index.html")
    (a.out / "track-record.json").write_text(json.dumps(d, indent=1, sort_keys=True) + "\n")
    (a.out / "index.html").write_text(ai_labels.apply(render(d), "track-record", "track-record/index.html"))
    print(json.dumps({"as_of": d["as_of"], "day": d["chain"]["day"], **{k: d["counts"][k] for k in
                      ("questions", "forecasts", "checkpoints", "resolved", "scored")}}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
