# Ledger operations

Nobody writes to the live ledger directly. A change is proposed as a file here, reviewed in a pull request (the review is the human approval), and appended to the public chain by the next `daily-ledger` run. Each file is applied once, keyed by its SHA-256. Editing an applied file creates a new entry; nothing is rewritten.

| Folder | What it does |
|---|---|
| `corrections/<id>.yaml` | Adds an entry to the public corrections log (FR-PUB-11). See the format below. |
| `licence-reviews/<id>.yaml` | A periodic licence review (FR-ADM-04). Fields: `licence_id`, `reviewer`, `evidence_refreshed: true`, `changes_found`, `outcome` (confirmed, new_version_required, suspend, revoke), `next_review_at` and `quotes`. Each quote must be found word for word in a file under `licence-evidence/`. The same pull request must update `manifests/licences.yaml`, setting `review_due` for confirmed or `status` for suspend or revoke. The review limit is 365 days, or 90 days when the licence notes carry [U] or [A]. |
| `preregistrations/<name>.md` | Puts the document's SHA-256 on the chain. It is then anchored with the next checkpoint, so a later change to the rules shows. |
| `backtests/<name>.json` + `<name>.windows.jsonl` | A published backtest record (`cg-backtest@1`). The SHA-256 of both files goes on the chain. Backtests are labelled hindcasts: the Track Record page shows them in their own section and never adds them to the live scores. See below. |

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

## reports/<quarter>/

Inputs to the quarterly calibration report (FR-FOR-14). The daily job freezes the quarter's results on D+5 and
publishes the signed report once the validator passes. Until then the daily job output (`calibration_report.blocked`)
lists what is missing, including the questions that still need a post-mortem.

- `postmortems.yaml`: a list of `{slug, what_happened, why_we_missed, changes, author_role}`. `what_happened` and
  `why_we_missed` need at least 300 characters each; `changes` lists actions, or "none, with reasons".
- `commentary.yaml`: `{text, approved_by: research_director}`, at most 5,000 characters.

The numbers in the report are generated and cannot be edited. A resolution correction in the quarter makes the next
run publish a new version; the old one stays available as superseded.

## backtests/

Walk-forward backtests of the live models on archived public data, built by `src/cg/forecast/hindcast.py` with the
same model functions the daily job uses. Every window is in the `.windows.jsonl` file. The summary records the
SHA-256 of each input, the model selection, and a third-party section that scores FIRST EPSS against KEV listings
(FR-FOR-22 feed track, with its target mismatch stated). To rebuild:

```bash
curl -sSfO https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json
python -m cg.forecast.hindcast reduce-epss epss_daily.csv --start 2023-03-07 --end 2026-12-06
git clone --depth 1 --filter=blob:none --sparse https://github.com/github/advisory-database ghsa \
  && git -C ghsa sparse-checkout set advisories/github-reviewed
python -m cg.forecast.hindcast reduce-ghsa ghsa ghsa.csv
python -m cg.forecast.hindcast run --kev known_exploited_vulnerabilities.json --epss-daily epss_daily.csv \
  --ghsa ghsa.csv --epss-month <EPSS files dated the 1st> --out ledger-ops/backtests --name <name> --end <date>
```

The advisory database and the KEV catalogue change over time, so a rebuild on a later date gives slightly different
inputs. The input hashes in the summary identify the exact files used.
