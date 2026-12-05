#!/usr/bin/env python3
"""Aegis research feed: the hourly research intake that drives Aegis's self-improvement (CG-FS-15 §9).

Usage: python tools/aegis_research.py --state STATE.json --out docs/aegis-research [--now ISO]

Runs every hour in the public repository (free public-repo Actions minutes). Reads open research and vulnerability
sources, keeps metadata only (title, link, date, identifiers; never full text), classifies each item to the Aegis
engine it can improve, and writes docs/aegis-research/latest.json. The private platform's `cg-aegis improve` turns
the feed into rule-pack, watch-list and corpus updates behind an evaluation gate; the hourly improvement session
(docs/AEGIS-SELF-IMPROVE.md) does the parts that need judgement.

Sources (each with its own minimum interval, conditional requests, organisational User-Agent and back-off):
  arxiv     arXiv API, cs.CR + cs.AI/LG/CL, AI-attack, agent, prompt-injection, PQC and deepfake queries
            (metadata CC0, https://info.arxiv.org/help/api/tou.html; max 1 request per 3 s)
  ghsa      GitHub Advisory Database, reviewed advisories for AI / agent / MCP packages (CC BY 4.0)
  kev       CISA Known Exploited Vulnerabilities (U.S. Government work)
  eprint    IACR Cryptology ePrint Archive RSS (metadata only)
  openssh   OpenSSH release notes (latest version and its default key exchange; metadata only)
  atlas     MITRE ATLAS data (version and technique ids; Apache-2.0)
  ghsa_crypto  GitHub Advisory Database, reviewed advisories for wallet, chain-client and web3 libraries (CC BY 4.0)
            (the crypto channel, CG-FS-17-ACT C8; arXiv adds a blockchain-security query)
Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta

UA = "CyberGenesis-AegisResearch/1.0 (+https://github.com/ilanelkayam-create/cyber-genesis-ledger)"
KEEP_DAYS = 45
MAX_ITEMS = 800
MAX_BYTES = 8_000_000

ARXIV_QUERIES = {
    "guard": '(abs:"prompt injection" OR abs:jailbreak OR abs:"tool poisoning" OR abs:"LLM agent security" OR abs:"agent hijacking" OR abs:"model context protocol")',
    "pqc": '(abs:"post-quantum" OR abs:ML-KEM OR abs:Kyber OR abs:ML-DSA OR abs:"quantum cryptanalysis")',
    "deepfake": '(abs:deepfake OR abs:"voice cloning" OR abs:"synthetic speech detection" OR abs:"face forgery")',
    "mail": '(abs:phishing OR abs:"business email compromise" OR abs:"social engineering") AND (abs:LLM OR abs:"large language model")',
    "detect": '(abs:"intrusion detection" OR abs:"malware detection" OR abs:"alert triage" OR abs:"threat hunting") AND (abs:LLM OR abs:agent)',
    "supply": '(abs:"model poisoning" OR abs:backdoor OR abs:"supply chain") AND (abs:LLM OR abs:"machine learning model")',
    "crypto": '(abs:"smart contract" OR abs:DeFi OR abs:blockchain OR abs:"crypto wallet" OR abs:"cross-chain bridge") AND '
              '(abs:attack OR abs:exploit OR abs:vulnerability OR abs:security)',
}
CRYPTO_PACKAGES = {
    "npm": ["ethers", "web3", "viem", "wagmi", "@solana/web3.js", "@solana/spl-token", "@safe-global/protocol-kit",
            "@safe-global/api-kit", "bitcoinjs-lib", "@walletconnect/sign-client", "@reown/appkit", "@coinbase/wallet-sdk",
            "@metamask/sdk", "@ledgerhq/hw-app-eth", "@trezor/connect", "tronweb", "@ton/ton", "@tonconnect/sdk", "xrpl"],
    "pip": ["web3", "eth-account", "eth-abi", "solana", "solders", "bitcoinlib", "python-bitcoinlib", "tronpy"],
    "go": ["github.com/ethereum/go-ethereum", "github.com/btcsuite/btcd", "github.com/gagliardetto/solana-go"],
    "rust": ["solana-sdk", "solana-program", "alloy", "ethers", "bitcoin", "anchor-lang"],
}
AI_PACKAGES = {
    "pip": ["langchain", "langchain-core", "langchain-community", "langgraph", "llama-index", "llama-index-core", "transformers",
            "vllm", "litellm", "langflow", "gradio", "mlflow", "ray", "ollama", "openai", "anthropic", "mcp", "fastmcp",
            "crewai", "autogen", "pyautogen", "semantic-kernel", "haystack-ai", "chromadb", "qdrant-client", "torch",
            "safetensors", "huggingface-hub", "llama-cpp-python", "open-webui", "dspy", "guardrails-ai", "nemoguardrails",
            "keras", "onnx", "bentoml", "text-generation", "sglang", "lmdeploy", "agno", "smolagents", "pydantic-ai"],
    "npm": ["@modelcontextprotocol/sdk", "@modelcontextprotocol/server-filesystem", "@modelcontextprotocol/server-github",
            "@modelcontextprotocol/inspector", "mcp-remote", "langchain", "@langchain/core", "llamaindex", "ai", "openai",
            "@anthropic-ai/sdk", "@anthropic-ai/claude-code", "@google/gemini-cli", "flowise", "n8n", "@n8n/n8n-nodes-langchain",
            "@openai/codex", "ollama"],
    "go": ["github.com/mark3labs/mcp-go", "github.com/ollama/ollama", "github.com/modelcontextprotocol/go-sdk"],
}
KEV_AI = re.compile(r"(?i)\b(?:langflow|ollama|gradio|mlflow|ray|ai|llm|openai|copilot|mcp|nvidia triton|vllm|comfyui|open webui|"
                    r"litellm|n8n|flowise|anythingllm|jupyter|tensorflow|pytorch|hugging ?face)\b")
ENGINES = {
    "guard": re.compile(r"(?i)prompt injection|jailbreak|indirect injection|agent(?:ic)? (?:security|hijack)|tool poisoning|"
                        r"model context protocol|\bMCP\b|guardrail|LLM firewall|function calling attack|RAG poisoning"),
    "dlp": re.compile(r"(?i)exfiltrat|data leak|system prompt (?:leak|extraction)|membership inference|privacy leakage"),
    "pqc": re.compile(r"(?i)post-quantum|ML-KEM|Kyber|ML-DSA|Dilithium|SLH-DSA|SPHINCS|Falcon|FN-DSA|HQC|lattice|quantum (?:attack|cryptanalysis|computer)|Shor"),
    "mail": re.compile(r"(?i)phishing|business email compromise|\bBEC\b|social engineering|spear|smishing|vishing"),
    "deepfake": re.compile(r"(?i)deepfake|voice clon|synthetic (?:speech|voice|media)|face (?:swap|forgery)|liveness|anti-spoof"),
    "detect": re.compile(r"(?i)intrusion detection|malware|ransomware|anomaly detection|alert triage|threat hunting|SOC\b|EDR|XDR"),
    "supply": re.compile(r"(?i)model poisoning|backdoor|supply[- ]chain|pickle|malicious (?:model|package)|slopsquat|typosquat"),
    "crypto": re.compile(r"(?i)smart contract|\bDeFi\b|blockchain|crypto(?:currency| wallet| exchange)|\bwallet\b|bridge (?:hack|exploit)|"
                         r"cross-chain|flash[- ]loan|\bMEV\b|seed phrase|mnemonic|stablecoin|EIP-7702|account abstraction|multisig|"
                         r"\b(?:Ethereum|Bitcoin|Solana|Tron|Sui|Aptos)\b|\bweb3\b|drainer|oracle manipulation|reentrancy"),
}


def now_iso(dt=None) -> str:
    return (dt or datetime.now(UTC)).isoformat(timespec="seconds").replace("+00:00", "Z")


def fetch(url: str, state: dict, key: str, headers: dict | None = None) -> bytes | None:
    """Conditional GET with back-off state; returns None when not modified or on a handled error."""
    s = state.setdefault("http", {}).setdefault(key, {})
    if s.get("backoff_until") and s["backoff_until"] > time.time():
        return None
    h = {"User-Agent": UA, "Accept-Encoding": "identity"} | (headers or {})
    if s.get("etag"):
        h["If-None-Match"] = s["etag"]
    if s.get("modified"):
        h["If-Modified-Since"] = s["modified"]
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=40) as r:
            body = r.read(MAX_BYTES + 1)
            if len(body) > MAX_BYTES:
                raise ValueError("response too large")
            s["etag"], s["modified"] = r.headers.get("ETag"), r.headers.get("Last-Modified")
            s["errors"] = 0
            s.pop("backoff_until", None)
            return body
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None
        _backoff(s, e.code)
        state.setdefault("errors", []).append(f"{key}: HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as e:
        _backoff(s, 0)
        state.setdefault("errors", []).append(f"{key}: {type(e).__name__}")
    return None


def _backoff(s: dict, code: int) -> None:
    s["errors"] = s.get("errors", 0) + 1
    s["backoff_until"] = time.time() + min(6 * 3600, 300 * 2 ** min(s["errors"], 6)) * (3 if code == 429 else 1)


def due(state: dict, key: str, every_min: int, now: float) -> bool:
    last = state.setdefault("last_poll", {}).get(key, 0)
    if now - last < every_min * 60 - 30:
        return False
    state["last_poll"][key] = now
    return True


def engines_for(text: str) -> list[str]:
    return sorted(e for e, rx in ENGINES.items() if rx.search(text))


def item(source: str, ident: str, title: str, url: str, published: str, extra: dict | None = None, hint: str = "") -> dict:
    title = re.sub(r"\s+", " ", title or "").strip()
    eng = engines_for(title + " " + hint)
    return {"id": f"{source}:{ident}", "source": source, "title": title[:300], "url": url, "published": published,
            "engines": eng, **(extra or {})}


# ------------------------------------------------------------------------------------------------ sources
def src_arxiv(state: dict) -> list[dict]:
    out = []
    ns = {"a": "http://www.w3.org/2005/Atom"}
    for engine, q in ARXIV_QUERIES.items():
        query = f"cat:cs.CR AND {q}" if engine != "deepfake" else f"(cat:cs.CR OR cat:cs.SD OR cat:cs.CV) AND {q}"
        url = "https://export.arxiv.org/api/query?" + urllib.parse.urlencode(
            {"search_query": query, "sortBy": "submittedDate", "sortOrder": "descending", "max_results": 40})
        body = fetch(url, state, f"arxiv-{engine}")
        time.sleep(3.1)                                  # arXiv API terms: no more than one request every 3 seconds
        if not body:
            continue
        try:
            root = ET.fromstring(body)
        except ET.ParseError:
            continue
        for e in root.findall("a:entry", ns):
            aid = (e.findtext("a:id", "", ns) or "").rsplit("/", 1)[-1]
            title = e.findtext("a:title", "", ns)
            summ = (e.findtext("a:summary", "", ns) or "")[:1500]
            it = item("arxiv", re.sub(r"v\d+$", "", aid), title, f"https://arxiv.org/abs/{aid}", (e.findtext("a:published", "", ns) or "")[:10],
                      {"query": engine}, hint=summ)
            if engine not in it["engines"]:
                it["engines"] = sorted(set(it["engines"]) | {engine})
            out.append(it)
    return out


def src_ghsa(state: dict) -> tuple[list[dict], list[dict]]:
    items, advisories = [], []
    tok = os.environ.get("GITHUB_TOKEN")
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"} | ({"Authorization": f"Bearer {tok}"} if tok else {})
    for eco, pkgs in AI_PACKAGES.items():
        for i in range(0, len(pkgs), 20):
            chunk = pkgs[i:i + 20]
            url = "https://api.github.com/advisories?" + urllib.parse.urlencode(
                {"ecosystem": eco, "type": "reviewed", "per_page": 100, "sort": "published", "direction": "desc",
                 "affects": ",".join(chunk)})
            body = fetch(url, state, f"ghsa-{eco}-{i}", hdr)
            if not body:
                continue
            for a in json.loads(body):
                vulns = [{"package": v.get("package", {}).get("name"), "ecosystem": eco, "range": v.get("vulnerable_version_range"),
                          "patched": v.get("first_patched_version")} for v in a.get("vulnerabilities", [])]
                cwes = [c.get("cwe_id") for c in a.get("cwes", []) or []]
                adv = {"ghsa": a.get("ghsa_id"), "cve": a.get("cve_id"), "severity": a.get("severity"), "summary": a.get("summary", "")[:300],
                       "published": (a.get("published_at") or "")[:10], "cwes": cwes, "vulnerable": vulns, "url": a.get("html_url")}
                advisories.append(adv)
                it = item("ghsa", a.get("ghsa_id", ""), a.get("summary", ""), a.get("html_url", ""), adv["published"],
                          {"severity": adv["severity"], "cve": adv["cve"], "cwes": cwes, "packages": [v["package"] for v in vulns]},
                          hint=" ".join(cwes) + (" prompt injection" if "CWE-1427" in cwes else "") + " supply chain")
                items.append(it)
    return items, advisories


def src_ghsa_crypto(state: dict) -> tuple[list[dict], list[dict]]:
    """Reviewed advisories for wallet, chain-client and web3 libraries (the crypto channel)."""
    items, advisories = [], []
    tok = os.environ.get("GITHUB_TOKEN")
    hdr = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"} | ({"Authorization": f"Bearer {tok}"} if tok else {})
    for eco, pkgs in CRYPTO_PACKAGES.items():
        url = "https://api.github.com/advisories?" + urllib.parse.urlencode(
            {"ecosystem": eco, "type": "reviewed", "per_page": 100, "sort": "published", "direction": "desc", "affects": ",".join(pkgs)})
        body = fetch(url, state, f"ghsa-crypto-{eco}", hdr)
        if not body:
            continue
        for a in json.loads(body):
            vulns = [{"package": v.get("package", {}).get("name"), "ecosystem": eco, "range": v.get("vulnerable_version_range"),
                      "patched": v.get("first_patched_version")} for v in a.get("vulnerabilities", [])]
            adv = {"ghsa": a.get("ghsa_id"), "cve": a.get("cve_id"), "severity": a.get("severity"), "summary": a.get("summary", "")[:300],
                   "published": (a.get("published_at") or "")[:10], "vulnerable": vulns, "url": a.get("html_url")}
            advisories.append(adv)
            it = item("ghsa", a.get("ghsa_id", ""), a.get("summary", ""), a.get("html_url", ""), adv["published"],
                      {"severity": adv["severity"], "cve": adv["cve"], "packages": [v["package"] for v in vulns]}, hint="crypto wallet web3")
            it["engines"] = sorted(set(it["engines"]) | {"crypto"})
            items.append(it)
    return items, advisories


def src_kev(state: dict) -> list[dict]:
    body = fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", state, "kev")
    if not body:
        return []
    out = []
    for v in json.loads(body).get("vulnerabilities", []):
        text = f"{v.get('vendorProject')} {v.get('product')} {v.get('vulnerabilityName')}"
        if not KEV_AI.search(text):
            continue
        out.append(item("kev", v.get("cveID", ""), f"{v.get('cveID')}: {v.get('vulnerabilityName')}",
                        f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}", v.get("dateAdded", ""),
                        {"vendor": v.get("vendorProject"), "product": v.get("product"), "ransomware": v.get("knownRansomwareCampaignUse")},
                        hint="supply chain AI"))
    return out


def src_eprint(state: dict) -> list[dict]:
    body = fetch("https://eprint.iacr.org/rss/rss.xml", state, "eprint")
    if not body:
        return []
    out = []
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return []
    for it in root.iter("item"):
        title, link = it.findtext("title", ""), it.findtext("link", "")
        desc = (it.findtext("description", "") or "")[:1500]
        x = item("eprint", link.rsplit("/", 2)[-2] + "/" + link.rsplit("/", 1)[-1] if link.count("/") > 3 else link, title, link,
                 (it.findtext("pubDate", "") or "")[:16], hint=desc)
        if "pqc" in x["engines"]:
            out.append(x)
    return out


def src_openssh(state: dict) -> dict | None:
    body = fetch("https://www.openssh.com/releasenotes.html", state, "openssh")
    if not body:
        return None
    m = re.search(rb"OpenSSH\s+(\d+\.\d+(?:p\d)?)\s*/?\s*(?:OpenSSH\s+\d+\.\d+p?\d*)?\s*\(\s*(\d{4}-\d{2}-\d{2})\s*\)", body)
    if not m:
        m = re.search(rb"OpenSSH\s+(\d+\.\d+)", body)
        return {"latest": m.group(1).decode()} if m else None
    return {"latest": m.group(1).decode(), "date": m.group(2).decode()}


def src_atlas(state: dict) -> dict | None:
    body = fetch("https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml", state, "atlas")
    if not body:
        return None
    ver = re.search(rb"(?m)^version:\s*['\"]?([\w.\-]+)", body)
    ids = sorted({x.decode() for x in re.findall(rb"\bAML\.T\d{4}(?:\.\d{3})?\b", body)})
    return {"version": ver.group(1).decode() if ver else "", "techniques": ids}


SOURCES = [("arxiv", 60, src_arxiv), ("ghsa", 60, src_ghsa), ("ghsa_crypto", 60, src_ghsa_crypto), ("kev", 60, src_kev), ("eprint", 60, src_eprint),
           ("openssh", 720, src_openssh), ("atlas", 720, src_atlas)]


# ------------------------------------------------------------------------------------------------ run
def run(state: dict, out_dir: str, now: datetime) -> dict:
    t = now.timestamp()
    path = os.path.join(out_dir, "latest.json")
    prev = {}
    if os.path.exists(path):
        with open(path) as f:
            prev = json.load(f)
    items = {i["id"]: i for i in prev.get("items", [])}
    signals = prev.get("signals", {})
    seen = set(state.setdefault("seen", []))
    new: list[str] = []
    polled = []
    state["errors"] = []
    for key, every, fn in SOURCES:
        if not due(state, key, every, t):
            continue
        polled.append(key)
        res = fn(state)
        if key == "ghsa":
            res, adv = res
            if adv:
                byid = {a["ghsa"]: a for a in signals.get("ai_advisories", [])}
                byid.update({a["ghsa"]: a for a in adv})
                signals["ai_advisories"] = sorted(byid.values(), key=lambda a: a["published"], reverse=True)[:400]
        if key == "ghsa_crypto":
            res, adv = res
            if adv:
                byid = {a["ghsa"]: a for a in signals.get("crypto_advisories", [])}
                byid.update({a["ghsa"]: a for a in adv})
                signals["crypto_advisories"] = sorted(byid.values(), key=lambda a: a["published"], reverse=True)[:400]
        if key == "openssh" and res:
            signals["openssh"] = res
            continue
        if key == "atlas" and res:
            signals["atlas"] = {"version": res["version"], "technique_count": len(res["techniques"]), "techniques": res["techniques"]}
            continue
        for it in res or []:
            it.setdefault("first_seen", now_iso(now))
            if it["id"] not in seen:
                new.append(it["id"])
                seen.add(it["id"])
                it["first_seen"] = now_iso(now)
            elif it["id"] in items:
                it["first_seen"] = items[it["id"]].get("first_seen", it["first_seen"])
            items[it["id"]] = it
    cutoff = (now - timedelta(days=KEEP_DAYS)).isoformat()
    kept = sorted((i for i in items.values() if i.get("first_seen", "") >= cutoff[:19]),
                  key=lambda i: i.get("first_seen", ""), reverse=True)[:MAX_ITEMS]
    state["seen"] = sorted(seen)[-20000:]
    by_engine = {e: sum(e in i["engines"] for i in kept) for e in ENGINES}
    doc = {"schema": "cg-aegis-research-v1", "generated": now_iso(now), "polled": polled, "errors": state["errors"],
           "new": new[:300], "new_count": len(new), "by_engine": by_engine, "signals": signals, "items": kept,
           "licences": {"arxiv": "metadata CC0", "ghsa": "CC BY 4.0", "ghsa_crypto": "CC BY 4.0", "kev": "U.S. Government work", "eprint": "metadata only",
                        "openssh": "metadata only", "atlas": "Apache-2.0"},
           "note": "Automatic keyword classification of research metadata; not verified analysis."}
    digest = hashlib.sha256(json.dumps([doc["items"], doc["signals"]], sort_keys=True).encode()).hexdigest()
    doc["digest"] = digest
    changed = digest != prev.get("digest")
    if changed:
        os.makedirs(out_dir, exist_ok=True)
        with open(path, "w") as f:
            json.dump(doc, f, indent=1, ensure_ascii=False)
    return {"changed": changed, "new": len(new), "polled": polled, "errors": state["errors"]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--state", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--now")
    a = ap.parse_args(argv)
    state = {}
    if os.path.exists(a.state):
        with open(a.state) as f:
            state = json.load(f)
    now = datetime.fromisoformat(a.now.replace("Z", "+00:00")) if a.now else datetime.now(UTC)
    r = run(state, a.out, now)
    with open(a.state, "w") as f:
        json.dump(state, f)
    print(json.dumps(r))
    gh = os.environ.get("GITHUB_OUTPUT")
    if gh:
        with open(gh, "a") as f:
            f.write(f"commit={'none' if not r['changed'] else str(r['new']) + ' new'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
