#!/usr/bin/env python3
"""Attack watch: near-real-time check for large AI-enabled or quantum-related attacks on an industry or a country.

Usage: python tools/attack_watch.py --state STATE.json --out docs/watch [--repo owner/name] [--issues] [--now ISO]

Runs every 5 minutes in the public repository (GitHub's shortest schedule). Each run polls only the sources whose own
minimum interval has passed (see SOURCES), with conditional requests (ETag / Last-Modified), an organisational
User-Agent, robots.txt checks and back-off on errors and 429s (FR-ING-04, FR-ING-07). Every finding keeps its source:
publisher, link, retrieval time, licence and the phrases that matched. Article text is read in memory and never
stored: news and agency feeds are kept as metadata only (headline, link, date), per their licence entries (FR-ING-06).

Levels:
  alert  AI-or-quantum attack + mass scale (campaign, mass exploitation, thousands of victims ...) + a named industry
         or country. "Confirmed" when an official agency reports it or 2+ independent publishers do.
  watch  AI-or-quantum attack + either scale or a named target.
Only the Python standard library is used, so anyone can rerun it on a clone of the public repository.
Findings are automatic keyword matches, not verified analysis. They are signals for a human to read, not forecasts.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
import urllib.robotparser
import xml.etree.ElementTree as ET
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

UA = "CyberGenesis-AttackWatch/1.0 (+https://github.com/ilanelkayam-create/cyber-genesis-ledger)"
MAX_BYTES = 5_000_000
KEEP_DAYS = 30
RULES_VERSION = 2   # 2: headline must report an attack that happened (30 Nov 2026, after the first live run)
MAX_FINDINGS = 600
CLUSTER_HOURS = 72
OFFICIAL = "official"
LIC_US_GOV = ("U.S. Government work (public domain), CISA website terms", "https://www.cisa.gov/privacy-policy")
LIC_META = "metadata only: headline, link and date; article text not stored"

# Each source: its own minimum interval (never polled more often, whatever the schedule), licence and storage mode.
SOURCES = [
    {"key": "cisa-advisories", "name": "CISA cybersecurity advisories", "kind": "rss", "tier": OFFICIAL,
     "url": "https://www.cisa.gov/cybersecurity-advisories/all.xml", "every_min": 10,
     "licence": LIC_US_GOV[0], "licence_url": LIC_US_GOV[1], "storage": "metadata"},
    {"key": "cisa-kev", "name": "CISA Known Exploited Vulnerabilities", "kind": "kev", "tier": OFFICIAL,
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "every_min": 30,
     "licence": LIC_US_GOV[0], "licence_url": LIC_US_GOV[1], "storage": "metadata"},
    {"key": "ncsc-uk", "name": "UK NCSC news, alerts and reports", "kind": "rss", "tier": OFFICIAL,
     "url": "https://www.ncsc.gov.uk/api/1/services/v1/all-rss-feed.xml", "every_min": 15,
     "licence": "Open Government Licence v3.0",
     "licence_url": "https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/",
     "storage": "metadata"},
    {"key": "cccs-ca", "name": "Canadian Centre for Cyber Security alerts and advisories", "kind": "rss",
     "tier": OFFICIAL, "url": "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
     "every_min": 15, "licence": "Government of Canada terms (link and headline only)",
     "licence_url": "https://www.cyber.gc.ca/en/terms-conditions", "storage": "metadata"},
    {"key": "aiid", "name": "AI Incident Database", "kind": "rss", "tier": "database",
     "url": "https://incidentdatabase.ai/rss.xml", "every_min": 60, "licence": "CC BY-SA 4.0",
     "licence_url": "https://incidentdatabase.ai/terms-of-use/", "storage": "metadata"},
    {"key": "mitre-atlas", "name": "MITRE ATLAS case studies", "kind": "atlas", "tier": "database",
     "url": "https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/ATLAS.yaml", "every_min": 60,
     "licence": "Apache-2.0 (ATLAS data), (c) The MITRE Corporation",
     "licence_url": "https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE", "storage": "metadata"},
    {"key": "gdelt", "name": "GDELT DOC 2.0 news search (global, multilingual)", "kind": "gdelt", "tier": "news",
     "url": "https://api.gdeltproject.org/api/v2/doc/doc?" + urllib.parse.urlencode({
         "query": '(cyberattack OR "cyber attack" OR ransomware OR hackers OR "data breach" OR malware) '
                  '(AI OR "artificial intelligence" OR deepfake OR LLM OR quantum)',
         "mode": "ArtList", "format": "json", "maxrecords": "75", "sort": "DateDesc", "timespan": "30min"}),
     "every_min": 15, "licence": "GDELT terms: free use with citation",
     "licence_url": "https://www.gdeltproject.org/about.html#termsofuse", "storage": "metadata"},
    {"key": "bleepingcomputer", "name": "BleepingComputer", "kind": "rss", "tier": "news",
     "url": "https://www.bleepingcomputer.com/feed/", "every_min": 10, "licence": LIC_META, "storage": "metadata"},
    {"key": "therecord", "name": "The Record (Recorded Future News)", "kind": "rss", "tier": "news",
     "url": "https://therecord.media/feed", "every_min": 10, "licence": LIC_META, "storage": "metadata"},
    {"key": "thehackernews", "name": "The Hacker News", "kind": "rss", "tier": "news",
     "url": "https://feeds.feedburner.com/TheHackersNews", "every_min": 10, "licence": LIC_META,
     "storage": "metadata"},
    {"key": "securityweek", "name": "SecurityWeek", "kind": "rss", "tier": "news",
     "url": "https://www.securityweek.com/feed/", "every_min": 10, "licence": LIC_META, "storage": "metadata"},
    # Backup news coverage for GDELT, which often answers 429 to GitHub's shared runner addresses (30 Nov 2026).
    # Direct publisher feeds have no shared-IP quota; together they widen the corroboration base.
    {"key": "darkreading", "name": "Dark Reading", "kind": "rss", "tier": "news",
     "url": "https://www.darkreading.com/rss.xml", "every_min": 15, "licence": LIC_META, "storage": "metadata"},
    {"key": "theregister", "name": "The Register (security)", "kind": "rss", "tier": "news",
     "url": "https://www.theregister.com/security/headlines.atom", "every_min": 15, "licence": LIC_META,
     "storage": "metadata"},
    {"key": "cyberscoop", "name": "CyberScoop", "kind": "rss", "tier": "news",
     "url": "https://cyberscoop.com/feed/", "every_min": 15, "licence": LIC_META, "storage": "metadata"},
    {"key": "helpnetsecurity", "name": "Help Net Security", "kind": "rss", "tier": "news",
     "url": "https://www.helpnetsecurity.com/feed/", "every_min": 15, "licence": LIC_META, "storage": "metadata"},
    {"key": "infosecurity-magazine", "name": "Infosecurity Magazine", "kind": "rss", "tier": "news",
     "url": "https://www.infosecurity-magazine.com/rss/news/", "every_min": 15, "licence": LIC_META,
     "storage": "metadata"},
    {"key": "securityaffairs", "name": "Security Affairs", "kind": "rss", "tier": "news",
     "url": "https://securityaffairs.com/feed", "every_min": 15, "licence": LIC_META, "storage": "metadata"},
]
SOURCE = {s["key"]: s for s in SOURCES}

# ---------------------------------------------------------------- classification (in memory; text is never stored)
I = re.IGNORECASE
ATTACK = re.compile(r"\b(?:(?:cyber-?)?attack|(?:cyber-?)?attacks|attacked|attackers?|breach(?:es|ed)?|hack(?:s|ed|ers?|ing)?|ransomware|"
                    r"exploit(?:s|ed|ation)?|campaigns?|intrusions?|compromis(?:e|ed|es)|espionage|malware|"
                    r"phishing|fraud|scam|extortion|stolen|leak(?:ed)?|threat actors?|APT\d*|zero-day|"
                    r"harvest[- ]now)\b", I)
# The headline itself must report an attack, or the text must say it happened. Vulnerability advisories ("an attacker
# could ...") and warnings about the future are not attacks.
HAPPENED = re.compile(r"exploited in the wild|actively exploited|under active exploitation|known exploited|"
                      r"\b(?:were|was|have been|has been) (?:breached|hacked|compromised|targeted|attacked)\b|"
                      r"\bclaimed responsibility\b|\bconfirm(?:s|ed) (?:a |an |the )?(?:attack|breach|intrusion)", I)
FUTURE = re.compile(r"\bwithin (?:the next )?\w+ (?:years?|months)\b|\b(?:could|may|might|would)\b|"
                    r"\bwill (?:face|see|be|hit|target)\b|\bwarns? (?:of|that|about)\b|\bpredict\w*|\bforecasts?\b|"
                    r"\bby 20\d\d\b|\bin (?:the )?(?:future|coming years)\b|\bpreparing for\b|\bthreat landscape\b", I)
NOT_ATTACK = re.compile(r"\b(?:raises?|funding|series [a-e]|acquires?|acquisition|webinar|podcast|launches|"
                        r"partnership|sponsored (?:post|content|by)|deal of the day|review:|how to|best .* tools)\b", I)
AI_ENABLED = "AI-enabled attack"
AI_TARGETED = "Attack on AI system"
QUANTUM = "Quantum-related"
AI_PATTERNS = {
    AI_ENABLED: re.compile(
        r"\bAI[- ](?:powered|driven|generated|assisted|orchestrated|enabled|automated|crafted|written|built)\b|"
        r"\bagentic (?:AI )?(?:attack|malware|intrusion|campaign|hack)|\bAI agents? (?:used|to (?:hack|attack|breach))|"
        r"\bdeep ?fakes?\b|voice[- ]clon|clon(?:ed|ing) (?:the )?voice|\b(?:using|used|with|via|abus\w+) "
        r"(?:ChatGPT|Claude|Gemini|Copilot|LLMs?|large language models?|generative AI|GenAI|AI tools?|AI models?|"
        r"artificial intelligence|AI agents?)\b|"
        r"\b(?:WormGPT|FraudGPT|GhostGPT|Xanthorox|PromptLock|LameHug)\b|\bAI malware\b|\bmalicious AI\b|"
        r"\bAI-(?:based|fuelled|fueled) (?:attack|phishing|fraud|scam)|\bvibe[- ]hack", I),
    AI_TARGETED: re.compile(
        r"prompt injection|model poisoning|data poisoning|\bjailbreak|\bLLMjacking\b|"
        r"\bmalicious (?:AI )?models? on Hugging Face|\bAI supply[- ]chain\b|\bMCP servers?\b|"
        r"\b(?:attack|attacks|hack|breach|exploit\w*) (?:on|of|against) (?:an? )?(?:AI|LLM|chatbot|AI model|AI agent)s?\b|"
        r"\b(?:Langflow|Ollama|ComfyUI|MLflow|Open WebUI|vLLM|LiteLLM|Flowise|Gradio|TorchServe|BentoML|"
        r"NVIDIA Triton|Ray (?:framework|cluster|Jobs)|ShadowRay|AnythingLLM|LangChain|LlamaIndex|Hugging Face)\b", I),
    QUANTUM: re.compile(
        r"harvest[- ]now,? decrypt[- ]later|store now,? decrypt later|\bHNDL\b|\bQ-?Day\b|\bCRQC\b|"
        r"cryptographically relevant quantum|quantum (?:attack|decrypt\w*|cryptanalys\w*|threat|hack\w*)|"
        r"quantum comput\w+ (?:break|crack|attack|threat)|post-quantum (?:flaw|vulnerab\w+|bug|side[- ]channel|downgrade)|"
        r"(?:ML-KEM|ML-DSA|Kyber|Dilithium|SLH-DSA|FALCON) (?:flaw|vulnerab\w+|side[- ]channel|attack|bug)", I),
}
SCALE = re.compile(
    r"\bmass(?:ive)?\b|\bwidespread\b|\blarge[- ]scale\b|\bwave of\b|\bspree\b|\bhundreds of\b|\bthousands of\b|"
    r"\bmillions? of\b|\bbillions? of\b|\bnationwide\b|\bcountrywide\b|\bsector[- ]wide\b|\bindustry[- ]wide\b|"
    r"\bworldwide\b|\bglobal(?:ly)? (?:campaign|attack|outage|wave)|\bemergency directive\b|\bsupply[- ]chain attack|"
    r"\bcritical infrastructure\b|\bmultiple (?:organi[sz]ations|countries|sectors|hospitals|banks|agencies)\b|"
    r"\b\d{1,3}(?:,\d{3})+\s+(?:organi[sz]ations|victims|customers|users|devices|servers|instances|systems|records)\b|"
    r"\b\d+(?:\.\d+)?\s*(?:million|billion)\s+(?:records|users|customers|people|accounts|devices)\b|"
    r"\$\d+(?:\.\d+)?\s?(?:million|billion|[MB]\b)|"
    r"\b(?:\d{2,}|dozens of)\s+(?:organi[sz]ations|companies|victims|hospitals|banks|agencies|firms|targets|"
    r"government entities|entities)\b", I)
INDUSTRIES = {
    "Healthcare": r"hospitals?|health ?care|healthcare|medical|patients?|pharma\w*|clinics?|NHS",
    "Finance and banking": r"banks?|banking|financial (?:sector|services|institutions?)|fintech|insurers?|insurance|"
                           r"credit unions?|payments? (?:provider|processor)|stock exchange",
    "Crypto and digital assets": r"crypto(?:currency)? (?:exchange|wallet|platform|firm)s?|DeFi|blockchain|web3|"
                                 r"stablecoins?",
    "Government and public sector": r"government|ministr(?:y|ies)|federal agenc\w+|municipal\w*|city of|"
                                    r"public sector|state agenc\w+|councils?|parliament|embass\w+",
    "Defense": r"defen[cs]e (?:contractors?|industry|sector|ministry)|military|armed forces",
    "Energy and utilities": r"energy|utilit(?:y|ies)|power (?:grid|plant|station)s?|electric\w*|oil and gas|"
                            r"pipelines?|nuclear|solar|wind farm",
    "Water": r"water (?:utilit\w+|treatment|system|sector|facilit\w+)|wastewater",
    "Telecommunications": r"telecom\w*|telcos?|mobile (?:operator|carrier)s?|ISPs?|internet service providers?|"
                          r"broadband",
    "Transport and logistics": r"airlines?|airports?|aviation|rail\w*|shipping|maritime|ports?|logistics|"
                               r"transport\w*|automotive|car makers?",
    "Manufacturing": r"manufactur\w+|factor(?:y|ies)|industrial|OT networks?|ICS|SCADA",
    "Education and research": r"universit(?:y|ies)|schools?|education\w*|students|colleges?|research institutes?",
    "Retail and e-commerce": r"retail\w*|e-?commerce|online stores?|shoppers|supermarkets?",
    "Technology and SaaS": r"SaaS|cloud (?:provider|service)s?|software (?:vendor|compan\w+|supply)|"
                           r"tech (?:compan\w+|firms?|giants?)|developers?|open[- ]source|npm|PyPI|GitHub",
    "Media and entertainment": r"media|broadcast\w*|news outlets?|gaming|streaming",
    "Legal and professional services": r"law firms?|legal sector|accounting firms?|consultanc\w+",
    "Food and agriculture": r"agricultur\w+|food (?:supply|sector|producers?)|farms?",
    "Hospitality and travel": r"hotels?|hospitality|travel (?:agenc\w+|sector)|casinos?",
}
INDUSTRY_RE = {k: re.compile(r"\b(?:" + v + r")\b", I) for k, v in INDUSTRIES.items()}
# name -> (ISO 3166 alpha-2, regex of names and demonyms). Actor phrases ("Iranian hackers") are not counted as targets.
COUNTRIES = {
    "United States": ("US", r"United States|U\.S\.|US|USA|America|American"),
    "Canada": ("CA", r"Canada|Canadian"), "Mexico": ("MX", r"Mexico|Mexican"),
    "Brazil": ("BR", r"Brazil|Brazilian"), "Argentina": ("AR", r"Argentina|Argentine|Argentinian"),
    "Chile": ("CL", r"Chile|Chilean"), "Colombia": ("CO", r"Colombia|Colombian"), "Peru": ("PE", r"Peru|Peruvian"),
    "United Kingdom": ("GB", r"United Kingdom|U\.K\.|UK|Britain|British|England|Scotland|Wales"),
    "Ireland": ("IE", r"Ireland|Irish"), "France": ("FR", r"France|French"), "Germany": ("DE", r"Germany|German"),
    "Italy": ("IT", r"Italy|Italian"), "Spain": ("ES", r"Spain|Spanish"), "Portugal": ("PT", r"Portugal|Portuguese"),
    "Netherlands": ("NL", r"Netherlands|Dutch"), "Belgium": ("BE", r"Belgium|Belgian"),
    "Switzerland": ("CH", r"Switzerland|Swiss"), "Austria": ("AT", r"Austria|Austrian"),
    "Poland": ("PL", r"Poland|Polish"), "Czechia": ("CZ", r"Czechia|Czech Republic|Czech"),
    "Romania": ("RO", r"Romania|Romanian"), "Ukraine": ("UA", r"Ukraine|Ukrainian"),
    "Russia": ("RU", r"Russia|Russian"), "Sweden": ("SE", r"Sweden|Swedish"), "Norway": ("NO", r"Norway|Norwegian"),
    "Denmark": ("DK", r"Denmark|Danish"), "Finland": ("FI", r"Finland|Finnish"),
    "Estonia": ("EE", r"Estonia|Estonian"), "Latvia": ("LV", r"Latvia|Latvian"),
    "Lithuania": ("LT", r"Lithuania|Lithuanian"), "Greece": ("GR", r"Greece|Greek"),
    "Turkey": ("TR", r"Turkey|Türkiye|Turkish"), "Israel": ("IL", r"Israel|Israeli"), "Iran": ("IR", r"Iran|Iranian"),
    "Saudi Arabia": ("SA", r"Saudi Arabia|Saudi"), "United Arab Emirates": ("AE", r"United Arab Emirates|UAE|Emirati"),
    "Qatar": ("QA", r"Qatar|Qatari"), "Egypt": ("EG", r"Egypt|Egyptian"), "Jordan": ("JO", r"Jordan|Jordanian"),
    "South Africa": ("ZA", r"South Africa|South African"), "Nigeria": ("NG", r"Nigeria|Nigerian"),
    "Kenya": ("KE", r"Kenya|Kenyan"), "India": ("IN", r"India|Indian"), "Pakistan": ("PK", r"Pakistan|Pakistani"),
    "China": ("CN", r"China|Chinese"), "Hong Kong": ("HK", r"Hong Kong"), "Taiwan": ("TW", r"Taiwan|Taiwanese"), "Japan": ("JP", r"Japan|Japanese"),
    "South Korea": ("KR", r"South Korea|South Korean|Korean"), "North Korea": ("KP", r"North Korea|North Korean|DPRK"),
    "Singapore": ("SG", r"Singapore|Singaporean"), "Indonesia": ("ID", r"Indonesia|Indonesian"),
    "Malaysia": ("MY", r"Malaysia|Malaysian"), "Philippines": ("PH", r"Philippines|Philippine|Filipino"),
    "Vietnam": ("VN", r"Vietnam|Vietnamese"), "Thailand": ("TH", r"Thailand|Thai"),
    "Australia": ("AU", r"Australia|Australian"), "New Zealand": ("NZ", r"New Zealand"),
    "European Union": ("EU", r"European Union|EU|Europe|European"),
}
COUNTRY_RE = {k: (iso, re.compile(r"\b(?:" + v + r")\b")) for k, (iso, v) in COUNTRIES.items()}  # case-sensitive
ACTOR_AFTER = re.compile(r"^\W{0,2}(?:state[- ]sponsored |state[- ]backed |government[- ]backed |-linked |-nexus |"
                         r"-aligned )?(?:hackers?|APT|threat actors?|spies|intelligence|cyber ?criminals?|"
                         r"cyber ?spies|operatives|ransomware gangs?|groups?|nation[- ]state)", I)


def _countries(text: str) -> tuple[list[str], list[str]]:
    targets, actors = set(), set()
    for name, (_, rx) in COUNTRY_RE.items():
        for m in rx.finditer(text):
            if name == "United States" and m.group(0) == "America" and "Latin America" in text:
                continue
            (actors if ACTOR_AFTER.match(text[m.end():m.end() + 40]) else targets).add(name)
    if "North Korea" in targets | actors:
        targets.discard("South Korea"); actors.discard("South Korea")
    return sorted(targets - actors) or sorted(targets), sorted(actors)


def classify(title: str, body: str = "") -> dict | None:
    """Tags for one item. Returns None when it is not an AI- or quantum-related attack report."""
    text = f"{title}\n{body}"
    if NOT_ATTACK.search(title) or FUTURE.search(title):
        return None
    if not ATTACK.search(title) and not HAPPENED.search(body):
        return None
    kinds, hits = [], []
    for kind, rx in AI_PATTERNS.items():
        ms = {m.group(0).strip() for m in rx.finditer(text)}
        if ms:
            kinds.append(kind); hits += sorted(ms)[:3]
    if not kinds:
        return None
    scale = sorted({m.group(0).strip() for m in SCALE.finditer(text)})[:4]
    industries = sorted(k for k, rx in INDUSTRY_RE.items() if rx.search(text))
    targets, actors = _countries(text)
    target = bool(industries or targets)
    level = "alert" if scale and target else "watch" if (scale or target) else None
    if not level:
        return None
    return {"level": level, "kinds": kinds, "matched": hits[:6], "scale": scale, "industries": industries[:5],
            "countries": targets[:6], "country_codes": [COUNTRIES[c][0] for c in targets[:6]], "actors": actors[:4]}


# ---------------------------------------------------------------- fetching (polite, conditional, bounded)
class Http:
    def __init__(self, token: str | None = None):
        self.token = token

    def get(self, url: str, etag: str | None = None, modified: str | None = None, accept: str = "*/*") -> tuple:
        req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": accept, "Accept-Encoding": "identity"})
        if etag:
            req.add_header("If-None-Match", etag)
        if modified:
            req.add_header("If-Modified-Since", modified)
        if self.token and urllib.parse.urlparse(url).hostname == "api.github.com":
            req.add_header("Authorization", f"Bearer {self.token}")
        try:
            with urllib.request.urlopen(req, timeout=25) as r:
                body = r.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise ValueError("response larger than 5 MB")
                return r.status, body, dict(r.headers)
        except urllib.error.HTTPError as e:
            return e.code, b"", dict(e.headers or {})


def robots_ok(http: Http, url: str, st: dict, now: datetime) -> bool:
    """FR-ING-07: respect robots.txt, checked at most once a day per host. Unreachable robots.txt = allowed."""
    host = urllib.parse.urlparse(url)
    rb = st.setdefault("robots", {}).get(host.netloc)
    if not rb or now - datetime.fromisoformat(rb["checked"]) > timedelta(days=1):
        rp = urllib.robotparser.RobotFileParser()
        try:
            code, body, _ = http.get(f"{host.scheme}://{host.netloc}/robots.txt")
            rp.parse(body.decode("utf-8", "replace").splitlines() if code == 200 else [])
        except Exception:
            rp.parse([])
        rb = {"checked": now.isoformat(), "ok": rp.can_fetch(UA, url)}
        st["robots"][host.netloc] = rb
    return rb["ok"]


def _strip(s: str | None) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", s or ""))).strip()


def _date(s: str | None) -> str | None:
    if not s:
        return None
    for f in (parsedate_to_datetime, lambda x: datetime.fromisoformat(x.replace("Z", "+00:00"))):
        try:
            d = f(s.strip())
            return (d if d.tzinfo else d.replace(tzinfo=UTC)).astimezone(UTC).isoformat(timespec="seconds")
        except Exception:
            pass
    m = re.match(r"(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z", s)  # GDELT seendate
    return f"{m[1]}-{m[2]}-{m[3]}T{m[4]}:{m[5]}:{m[6]}+00:00" if m else None


def parse_feed(body: bytes) -> list[dict]:
    """RSS 2.0 or Atom -> [{id, title, url, published, text}]. text is used in memory only."""
    root = ET.fromstring(body)
    out = []
    for it in root.iter():
        tag = it.tag.rsplit("}", 1)[-1]
        if tag not in ("item", "entry"):
            continue
        f = {c.tag.rsplit("}", 1)[-1]: c for c in it}
        link = f.get("link")
        url = (link.get("href") or link.text) if link is not None else None
        title = _strip("".join(f["title"].itertext()) if "title" in f else "")
        text = " ".join(_strip("".join(f[k].itertext())) for k in ("description", "summary", "content", "encoded") if k in f)
        pub = next((_date(f[k].text) for k in ("pubDate", "published", "updated", "date") if k in f), None)
        gid = f["guid"].text if "guid" in f else f["id"].text if "id" in f else url
        if title and url:
            out.append({"id": (gid or url).strip(), "title": title, "url": url.strip(), "published": pub,
                        "text": text[:4000]})
    return out


def items_for(src: dict, body: bytes, http: Http, st: dict, now: datetime) -> list[dict]:
    kind = src["kind"]
    if kind == "rss":
        return parse_feed(body)
    if kind == "gdelt":
        try:
            arts = json.loads(body.decode("utf-8", "replace") or "{}").get("articles", [])
        except json.JSONDecodeError:  # GDELT answers plain text for rate-limit or query errors
            raise ValueError(body[:120].decode("utf-8", "replace"))
        return [{"id": a["url"], "title": _strip(a.get("title")), "url": a["url"], "published": _date(a.get("seendate")),
                 "text": "", "publisher": a.get("domain"), "publisher_country": a.get("sourcecountry"),
                 "language": a.get("language")} for a in arts if a.get("url")]
    if kind == "kev":
        cut = (now - timedelta(days=30)).date().isoformat()
        out = []
        for v in json.loads(body).get("vulnerabilities", []):
            if (v.get("dateAdded") or "") < cut:
                continue
            title = f"{v.get('cveID')}: {v.get('vendorProject')} {v.get('product')} exploited in the wild"
            ransom = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
            text = f"{v.get('vulnerabilityName', '')}. {v.get('shortDescription', '')} exploited attack" + (
                " ransomware campaigns, mass exploitation" if ransom else "")
            out.append({"id": v.get("cveID"), "title": title, "published": _date(v.get("dateAdded")), "text": text,
                        "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext="
                               f"{v.get('cveID')}"})
        return out
    if kind == "atlas":   # the published ATLAS.yaml; case studies are "- id: AML.CSnnnn" blocks
        txt = body.decode("utf-8", "replace")
        ids = list(re.finditer(r"^\s*-?\s*id:\s*(AML\.CS\d+)\s*$", txt, re.M))
        seen = st.setdefault("atlas_ids", [])
        first = not seen
        st["atlas_ids"] = sorted({m[1] for m in ids} | set(seen))
        if first:      # baseline: the existing catalogue is history, not news
            return []
        out = []
        for i, m in enumerate(ids):
            if m[1] in seen:
                continue
            block = txt[m.end():ids[i + 1].start() if i + 1 < len(ids) else m.end() + 6000]
            name = re.search(r"^\s*name:\s*(.+)$", block, re.M)
            summ = re.search(r"^\s*summary:\s*([\s\S]{0,3000})", block, re.M)
            out.append({"id": m[1], "title": f"ATLAS case study (attack on AI system): "
                                                f"{(name[1] if name else m[1]).strip().strip(chr(39) + chr(34))}",
                        "url": f"https://atlas.mitre.org/studies/{m[1]}", "published": now.isoformat(timespec="seconds"),
                        "text": "attack on AI system " + (summ[1] if summ else "")})
        return out[:10]
    raise ValueError(f"unknown kind {kind}")


def due(src: dict, s: dict, now: datetime) -> bool:
    last = s.get("last_attempt")
    wait = src["every_min"] * (2 ** min(s.get("errors", 0), 7))          # exponential back-off on errors
    if s.get("retry_after"):
        if now < datetime.fromisoformat(s["retry_after"]):
            return False
    return not last or now - datetime.fromisoformat(last) >= timedelta(minutes=wait) - timedelta(seconds=30)


def poll(src: dict, state: dict, http: Http, now: datetime) -> list[dict]:
    s = state["sources"].setdefault(src["key"], {})
    if not due(src, s, now):
        return []
    s["last_attempt"] = now.isoformat(timespec="seconds")
    if src["kind"] in ("rss",) and not robots_ok(http, src["url"], state, now):
        s.update(last_status="blocked by robots.txt", errors=0)
        return []
    try:
        code, body, hdr = http.get(src["url"], s.get("etag"), s.get("modified"))
        if code == 304:
            s.update(last_status="not modified", last_ok=s["last_attempt"], errors=0)
            return []
        if code == 429 or code == 503:
            ra = hdr.get("Retry-After", "")
            secs = int(ra) if ra.isdigit() else 3600
            s["retry_after"] = (now + timedelta(seconds=secs)).isoformat(timespec="seconds")
            s.update(last_status=f"HTTP {code}, retry after {secs}s", errors=s.get("errors", 0) + 1)
            return []
        if code != 200:
            raise ValueError(f"HTTP {code}")
        items = items_for(src, body, http, state, now)
        s.update(etag=hdr.get("ETag"), modified=hdr.get("Last-Modified"), last_ok=s["last_attempt"], errors=0,
                 last_status=f"ok, {len(items)} items", retry_after=None)
    except Exception as e:  # one source failing never stops the others
        s.update(last_status=f"error: {str(e)[:160]}", errors=s.get("errors", 0) + 1)
        return []
    seen = s.setdefault("seen", [])
    seen_set = set(seen)
    found = []
    for it in items:
        h = hashlib.sha256(it["id"].encode()).hexdigest()[:16]
        if h in seen_set:
            continue
        seen.append(h); seen_set.add(h)
        tags = classify(it["title"], it.get("text", ""))
        if not tags:
            continue
        found.append({"id": f"{src['key']}:{h}", "source": src["key"], "source_name": src["name"],
                      "tier": src["tier"], "publisher": it.get("publisher") or src["name"],
                      "publisher_country": it.get("publisher_country"), "language": it.get("language"),
                      "title": it["title"][:300], "url": it["url"], "published": it.get("published"),
                      "retrieved": now.isoformat(timespec="seconds"), "licence": src["licence"],
                      "licence_url": src.get("licence_url"), **tags})
    s["seen"] = seen[-3000:]
    return found


# ---------------------------------------------------------------- events: findings about the same thing, grouped
def _key(f: dict) -> str:
    tgt = (f["industries"][:1] or ["any sector"])[0] + "|" + (f["countries"][:1] or ["any country"])[0]
    return "|".join(sorted(f["kinds"])) + "|" + tgt


def events(findings: list[dict]) -> list[dict]:
    """Group findings with the same kinds and the same first industry/country within 72 hours."""
    out: list[dict] = []
    for f in sorted(findings, key=lambda x: x.get("published") or x["retrieved"]):
        t = datetime.fromisoformat(f.get("published") or f["retrieved"])
        k = _key(f)
        ev = next((e for e in out if e["key"] == k and t - datetime.fromisoformat(e["last"]) <= timedelta(hours=CLUSTER_HOURS)), None)
        if not ev:
            ev = {"key": k, "kinds": f["kinds"], "industries": f["industries"][:1], "countries": f["countries"][:1],
                  "first": t.isoformat(), "findings": [], "publishers": [], "levels": []}
            out.append(ev)
        ev["last"] = t.isoformat()
        ev["findings"].append(f["id"])
        if f["publisher"] not in ev["publishers"]:
            ev["publishers"].append(f["publisher"])
        ev["levels"].append(f["level"])
    fx = {f["id"]: f for f in findings}
    for e in out:
        e["level"] = "alert" if "alert" in e["levels"] else "watch"
        e["official"] = any(fx[i]["tier"] == OFFICIAL for i in e["findings"])
        e["confirmed"] = e["official"] or len(e["publishers"]) >= 2
        e["id"] = hashlib.sha256(f"{e['key']}|{e['first']}".encode()).hexdigest()[:12]
        e["title"] = (" / ".join(e["kinds"]) + " — " + ", ".join(e["industries"] + e["countries"] or ["unnamed target"]))
        del e["levels"]
    return sorted(out, key=lambda e: e["last"], reverse=True)


# ---------------------------------------------------------------- GitHub issues for confirmed alerts
def gh(token: str, repo: str, method: str, path: str, data: dict) -> dict:
    req = urllib.request.Request(f"https://api.github.com/repos/{repo}/{path}", method=method,
                                 data=json.dumps(data).encode(), headers={
                                     "Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                     "User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=25) as r:
        return json.loads(r.read() or b"{}")


def _src_lines(fs: list[dict]) -> str:
    return "\n".join(f"- [{f['title']}]({f['url']}) — {f['publisher']} ({f['source_name']}), published "
                     f"{(f.get('published') or '?')[:16]}, retrieved {f['retrieved'][:16]} UTC; licence: {f['licence']}"
                     for f in fs)


def raise_issues(evs: list[dict], fx: dict, state: dict, token: str, repo: str) -> list[str]:
    done = state.setdefault("issues", {})
    log = []
    for e in evs:
        if e["level"] != "alert" or not e["confirmed"]:
            continue
        fs = [fx[i] for i in e["findings"] if i in fx]
        rec = done.get(e["id"])
        try:
            if not rec:
                body = (f"**Automatic attack-watch alert** (keyword match, not verified analysis)\n\n"
                        f"- Kind: {', '.join(e['kinds'])}\n- Target: {', '.join(e['industries'] + e['countries'])}\n"
                        f"- Scale phrases: {', '.join(sorted({p for f in fs for p in f['scale']}))}\n"
                        f"- Reported by: {', '.join(e['publishers'])}"
                        f"{' (includes an official agency)' if e['official'] else ''}\n\n"
                        f"### Sources\n{_src_lines(fs)}\n\nLive page: https://{repo.split('/')[0]}.github.io/"
                        f"{repo.split('/')[1]}/watch/\n")
                r = gh(token, repo, "POST", "issues", {"title": f"[attack-watch] {e['title']}"[:250], "body": body,
                                                       "labels": ["attack-watch"]})
                done[e["id"]] = {"number": r["number"], "posted": e["findings"]}
                e["issue"] = r["number"]; log.append(f"opened #{r['number']}")
            else:
                e["issue"] = rec["number"]
                new = [f for f in fs if f["id"] not in rec["posted"]]
                if new:
                    gh(token, repo, "POST", f"issues/{rec['number']}/comments",
                       {"body": "More sources for this alert:\n\n" + _src_lines(new)})
                    rec["posted"] += [f["id"] for f in new]; log.append(f"updated #{rec['number']}")
        except Exception as ex:
            log.append(f"issue error: {str(ex)[:120]}")
    return log


# ---------------------------------------------------------------- outputs
def append_archive(out: str, new: list[dict]) -> int:
    """Append-only monthly archive docs/watch/archive/YYYY-MM.jsonl (by retrieval month). It is the public record the
    attack-watch follow-up forecast questions resolve from, so lines are never rewritten; each carries rules_version."""
    if not new:
        return 0
    d = os.path.join(out, "archive")
    os.makedirs(d, exist_ok=True)
    for f in sorted(new, key=lambda x: x["retrieved"]):
        with open(os.path.join(d, f["retrieved"][:7] + ".jsonl"), "a") as fh:
            fh.write(json.dumps({**f, "rules_version": RULES_VERSION}, ensure_ascii=False, sort_keys=True) + "\n")
    return len(new)


def _ai_labels():
    """AI Act Art. 50 marking (FR-PUB-04); tools/ai_labels.py is published next to this tool."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import ai_labels
    return ai_labels


def write_outputs(out: str, doc: dict) -> None:
    os.makedirs(out, exist_ok=True)
    doc = {**doc, "ai_content": _ai_labels().record("attack-watch", "watch/index.html")}
    with open(os.path.join(out, "watch.json"), "w") as fh:
        json.dump(doc, fh, indent=1, ensure_ascii=False)
    al = [e for e in doc["events"] if e["level"] == "alert"][:50]
    fx = {f["id"]: f for f in doc["findings"]}
    esc = lambda s: html.escape(str(s or ""), quote=True)
    entries = "".join(
        f"<entry><id>urn:cg:attack-watch:{e['id']}</id><title>{esc(('' if e['confirmed'] else '[unconfirmed] ') + e['title'])}</title>"
        f"<updated>{esc(e['last'])}</updated><link href=\"{esc(fx[e['findings'][-1]]['url'])}\"/>"
        f"<summary>{esc('Sources: ' + '; '.join(fx[i]['publisher'] + ' ' + fx[i]['url'] for i in e['findings'] if i in fx))}</summary></entry>"
        for e in al if e["findings"][-1] in fx)
    with open(os.path.join(out, "alerts.xml"), "w") as fh:
        fh.write(f'<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom">'
                 f"<title>Cyber Genesis attack watch: AI and quantum attack alerts</title>"
                 f"<id>urn:cg:attack-watch</id><updated>{doc['checked_at']}</updated>{entries}</feed>")
    page = os.path.join(os.path.dirname(os.path.abspath(__file__)), "attack_watch.html")
    if os.path.exists(page):
        with open(page) as src, open(os.path.join(out, "index.html"), "w") as dst:
            dst.write(_ai_labels().apply(src.read(), "attack-watch", "watch/index.html"))


def volatile_free(doc: dict) -> str:
    d = {k: v for k, v in doc.items() if k not in ("checked_at", "sources", "run", "ai_content")}
    return json.dumps(d, sort_keys=True)


def run(state_path: str, out: str, now: datetime, http: Http, repo: str | None, token: str | None,
        issues: bool, only: list[str] | None = None) -> dict:
    state = json.load(open(state_path)) if os.path.exists(state_path) else {}
    state.setdefault("sources", {})
    prev_path = os.path.join(out, "watch.json")
    prev = json.load(open(prev_path)) if os.path.exists(prev_path) else {}
    findings = {f["id"]: f for f in prev.get("findings", [])}
    if prev and prev.get("rules_version") != RULES_VERSION:   # re-check what the earlier rules let in
        findings = {k: f for k, f in findings.items()
                    if classify(f["title"], " ".join(f.get("matched", []) + f.get("scale", [])))}
    polled, new = [], []
    for src in SOURCES:
        if only and src["key"] not in only:
            continue
        before = state["sources"].get(src["key"], {}).get("last_attempt")
        got = poll(src, state, http, now)
        if state["sources"][src["key"]].get("last_attempt") != before:
            polled.append(src["key"])
        new += got
        for f in got:
            findings[f["id"]] = f
    cut = (now - timedelta(days=KEEP_DAYS)).isoformat()
    kept = sorted((f for f in findings.values() if (f.get("published") or f["retrieved"]) >= cut),
                  key=lambda f: f.get("published") or f["retrieved"], reverse=True)[:MAX_FINDINGS]
    evs = events(kept)
    for e in evs:  # keep issue numbers already posted
        if e["id"] in state.get("issues", {}):
            e["issue"] = state["issues"][e["id"]]["number"]
    log = raise_issues(evs, {f["id"]: f for f in kept}, state, token, repo) if issues and token and repo else []
    doc = {
        "about": "Automatic check for large AI-enabled or quantum-related attacks on a named industry or country. "
                 "Findings are keyword matches on public headlines and advisories, not verified analysis. Each row "
                 "links its source; article text is not stored.",
        "cadence": "every 5 minutes (GitHub Actions minimum; runs can start late under load); each source is polled "
                   "no more often than its own interval",
        "checked_at": now.isoformat(timespec="seconds"),
        "rules_version": RULES_VERSION,
        "run": {"polled": polled, "new_findings": len(new), "issues": log},
        "rules": {"alert": "AI-or-quantum attack + scale phrase + named industry or country",
                  "watch": "AI-or-quantum attack + scale phrase or named target",
                  "confirmed": "an official agency (CISA, NCSC, CCCS) or 2+ independent publishers report it",
                  "window_days": KEEP_DAYS, "group_hours": CLUSTER_HOURS},
        "sources": [{"key": s["key"], "name": s["name"], "url": s["url"], "tier": s["tier"],
                     "every_min": s["every_min"], "licence": s["licence"], "licence_url": s.get("licence_url"),
                     "storage": s["storage"], **{k: state["sources"].get(s["key"], {}).get(k)
                                                for k in ("last_ok", "last_attempt", "last_status", "errors")}}
                    for s in SOURCES],
        "counts": {"alerts": sum(e["level"] == "alert" for e in evs),
                   "confirmed_alerts": sum(e["level"] == "alert" and e["confirmed"] for e in evs),
                   "watch": sum(e["level"] == "watch" for e in evs), "findings": len(kept)},
        "events": evs,
        "findings": kept,
    }
    changed = volatile_free(doc) != volatile_free(prev) if prev else True
    stale = not prev or now - datetime.fromisoformat(prev.get("checked_at")) >= timedelta(minutes=55)
    write_outputs(out, doc)
    append_archive(out, new)
    with open(state_path, "w") as fh:
        json.dump(state, fh)
    return {"changed": changed, "heartbeat": stale, "new": len(new), "polled": polled, "issues": log,
            "counts": doc["counts"]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--state", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--repo")
    ap.add_argument("--issues", action="store_true", help="open GitHub issues for confirmed alerts")
    ap.add_argument("--only", nargs="*", help="poll only these source keys")
    ap.add_argument("--now")
    a = ap.parse_args(argv)
    now = datetime.fromisoformat(a.now) if a.now else datetime.now(UTC).replace(microsecond=0)
    token = os.environ.get("GITHUB_TOKEN")
    r = run(a.state, a.out, now, Http(token), a.repo, token, a.issues, a.only)
    print(json.dumps(r))
    gho = os.environ.get("GITHUB_OUTPUT")
    if gho:
        with open(gho, "a") as fh:
            fh.write(f"commit={'findings' if r['changed'] else 'heartbeat' if r['heartbeat'] else 'none'}\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
