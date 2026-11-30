# Pre-registration: AI early-warning question families (30 Nov 2026)

This document adds three question families about attacks on and through AI systems. It changes no rule in `2026-11-28-scoring-and-backtest-rules.md`. The scoring, baselines, annulment, reveal and evaluation rules there still apply, and so do the evaluation points E1 (23 Jan 2027) and E2 (29 May 2027). Its SHA-256 goes on the public chain and is anchored with the next checkpoint, like the earlier pre-registrations.

## Why

Only 2 of the 82 open questions were about AI, and both resolve in 2027 (the ATLAS technique counts). Nothing on the ledger measured, at a monthly horizon, whether exploitation of the AI stack is speeding up. These families do that, using sources the platform already archives (CISA KEV) or now archives (the GitHub Advisory Database, CC BY 4.0).

## The AI-infrastructure list

The KEV families count entries whose `vendorProject` and `product` fields match the versioned list `manifests/aiwarn/ai-stack.yaml`. Version 1.0.0 covers seven categories: model serving and inference gateways, agent and LLM application frameworks, chat and generation front ends, ML operations and notebooks, vector stores, model libraries, and AI assistants built into commercial products.

- **What a question records.** Each question stores the list version and the SHA-256 of its canonical JSON in its resolution rule.
- **Changing the list.** A change needs a new version. The old version is kept under `manifests/aiwarn/versions/`, so open questions resolve with the list they were issued under.
- **Mismatches.** If the stored hash does not match, the question stays unresolved until a human resolves it, and the ambiguity rate counts it.
- **Names in questions.** Titles and criteria name no vendor or product (A-03). The list itself is public in the repository.

## The families

| Family | Question | Horizon | Platform model | Baseline |
|---|---|---|---|---|
| `ai-kev-month` (D2, binary) | Will CISA add at least one AI-infrastructure entry to KEV in a calendar month? | next 3 months | P(at least one) from a negative binomial. The monthly mean is half the last 6 full months plus half the last 12. The variance comes from the last 12 months. | Share of the last 12 months with at least one entry, Laplace-smoothed: (k+1)/14 |
| `ai-kev-qtr` (D2, count) | AI-infrastructure KEV additions in a calendar quarter | next 2 quarters | Negative binomial over three months, with the same monthly mean and variance | Poisson at 3 × the 12-month mean |
| `ghsa-pi-month` (D2, count) | Reviewed, not withdrawn GitHub advisories citing CWE-1427 (prompt injection), by published month | next 3 months | Negative binomial with a log-linear trend over up to 24 months, shrunk 50% to the trailing mean (the KEV monthly model) | Base-rate count over the last 6 months |

- **Resolution.** KEV families resolve from the first KEV snapshot taken at least two days after the window ends. `ghsa-pi-month` resolves from a snapshotted query to `GET https://api.github.com/advisories?type=reviewed&cwes=1427&published=<from>..<to>`, taken at least seven days after the month ends.
- **Late reviews.** GitHub keeps the original publication date when it reviews an older advisory. Advisories reviewed after that snapshot do not count.
- **When `ghsa-pi-month` opens.** It opens only after every month since November 2024 has been fetched and at least 12 full months exist. It also needs the advisory source to pass the FR-FOR-03 continuity gate (at least one archived snapshot).
- **Backtest of the KEV families.** This was walk-forward with as-of data only, using monthly windows from January 2024 to November 2026 on the KEV catalog of 30 Nov 2026 with list 1.0.0.
  - `ai-kev-month`: 35 windows. Brier score 0.120 against 0.140 for the baseline (Brier skill +0.14). Log score 0.418 against 0.429.
  - `ai-kev-qtr`: 11 quarters. CRPS 0.721 against 0.776 (skill +0.07).
  - The counts are small: 13 entries in all, every one of them from 2025 or 2026. The skill estimates are therefore wide, and they are reported as they turn out.
- **Reporting.** Each family is reported on its own at E1 and E2 and is also included in the total.

## The early-warning document (not scored)

The daily job also computes the AI early-warning document (`src/cg/aiwarn.py`) and puts its hash on the public chain (`sig.aiwarn.computed`). The document holds:

- AI-infrastructure KEV entries
- AI-package and CWE-1427 advisories
- EPSS jumps between daily files
- the share of KEV additions listed within 1 and 7 days of CVE publication against the year before

Its alert thresholds are [A] defaults, recorded in every document. The document makes no forecasts and is not scored.
