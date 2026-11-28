# Ledger operations

Nobody writes to the live ledger directly. A change is proposed as a file here, reviewed in a pull request (the review is the human approval), and appended to the public chain by the next `daily-ledger` run. Each file is applied once, keyed by its SHA-256. Editing an applied file creates a new entry; nothing is rewritten.

| Folder | What it does |
|---|---|
| `corrections/<id>.yaml` | Adds an entry to the public corrections log (FR-PUB-11). See the format below. |
| `licence-reviews/<id>.yaml` | A periodic licence review (FR-ADM-04). Fields: `licence_id`, `reviewer`, `evidence_refreshed: true`, `changes_found`, `outcome` (confirmed, new_version_required, suspend, revoke), `next_review_at` and `quotes`. Each quote must be found word for word in a file under `licence-evidence/`. The same pull request must update `manifests/licences.yaml`, setting `review_due` for confirmed or `status` for suspend or revoke. The review limit is 365 days, or 90 days when the licence notes carry [U] or [A]. |
| `preregistrations/<name>.md` | Puts the document's SHA-256 on the chain. It is then anchored with the next checkpoint, so a later change to the rules shows. |

Correction format:

```yaml
ref: d1-kev-additions-2026-w49      # question slug, record hash, "methodology" or "site"
kind: resolution_fix                # typo | data_error | resolution_fix | method_change | other
summary: One sentence shown on the corrections page.
detail: What was wrong, what changed, and what did not.
resolution: {value: 7, ambiguous: false}   # only for kind: resolution_fix (re-scores the question)
```

## panel/

Expert panel files. `members.yaml` holds pseudonymous member ids, consent hashes and conflict sources.
`questions.yaml` is the panel subset. `forecasts/*.yaml` are the members' submissions. The daily job commits each
member forecast in the series `panel.<member_id>`. Then it issues the revealed `panel` (median, at least 3 members)
and `hybrid` (mean of panel and platform) series. See `src/cg/forecast/panel.py` and the pre-registration of
28 Nov 2026.
