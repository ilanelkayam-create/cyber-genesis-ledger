# Ledger operations

Nobody writes to the live ledger directly. A change is proposed as a file here, reviewed in a pull request (the review is the human approval), and appended to the public chain by the next `daily-ledger` run. Each file is applied once, keyed by its SHA-256. Editing an applied file creates a new entry; nothing is rewritten.

| Folder | What it does |
|---|---|
| `corrections/<id>.yaml` | Adds an entry to the public corrections log (FR-PUB-11). See the format below. |
| `preregistrations/<name>.md` | Puts the document's SHA-256 on the chain. It is then anchored with the next checkpoint, so a later change to the rules shows. |

Correction format:

```yaml
ref: d1-kev-additions-2026-w49      # question slug, record hash, "methodology" or "site"
kind: resolution_fix                # typo | data_error | resolution_fix | method_change | other
summary: One sentence shown on the corrections page.
detail: What was wrong, what changed, and what did not.
resolution: {value: 7, ambiguous: false}   # only for kind: resolution_fix (re-scores the question)
```
