# Pre-registration: forecast record at scale (7 Dec 2026)

This document adds eight question families to the live ledger, a new model for EPSS daily quantities, and daily revisions for short-horizon questions. It applies to questions opened on or after **8 December 2026** (the effective date). It changes no rule in `2026-11-28-scoring-and-backtest-rules.md`: scoring, baselines, annulment, reveal, evaluation points E1 (23 Jan 2027) and E2 (29 May 2027), and "results go out as they are" apply unchanged. Like the earlier pre-registrations, this file's SHA-256 goes on the public chain and is anchored with the next checkpoint.

## Why

On 6 Dec 2026 the ledger had 109 questions and 12 scored resolutions, and the platform series was behind its baselines (Count skill −0.042 on 4 questions, Quantity skill −0.033 on 7). Twelve resolutions say almost nothing about skill. These families add about 50 scored questions a week on the same three resolution sources the ledger already uses, so that each family has enough resolved questions for an honest skill estimate by E1, and the total passes several hundred scored questions in January 2027.

## The new families

| Family | Question | Horizon | Platform model | Baseline |
|---|---|---|---|---|
| `epss-daily-total` | CVE rows in the EPSS daily file of a given date | next 7 days | `stat.rw_robust` | random walk |
| `epss-daily-ge-0p01` | CVEs with EPSS ≥ 0.01 in that file | next 7 days | `stat.rw_robust` | random walk |
| `epss-daily-ge-0p5` | CVEs with EPSS ≥ 0.5 in that file | next 7 days | `stat.rw_robust` | random walk |
| `epss-daily-ge-0p9` | CVEs with EPSS ≥ 0.9 in that file | next 7 days | `stat.rw_robust` | random walk |
| `kev-any-day` | Will CISA add at least one KEV entry on a given business day? (binary) | next 7 days | P(at least one) from the `kev-day` weekday negative binomial | Poisson at the 90-day business-day mean |
| `ghsa-week-<key>` | Reviewed GitHub advisories published in an ISO week; keys `all`, `critical`, `high`, `npm`, `pip`, `go`, `composer`, `maven`, `rust`, `nuget`, `rubygems` (11 series) | next 4 weeks | `stat.ewma_negbin` | Poisson at the 52-week mean |

- **EPSS thresholds** are annulled when the file's `model_version` differs from the one recorded when the question opened, exactly as for `epss-ge-day`. The total is not annulled.
- **KEV** questions resolve from the first catalog snapshot taken at least two days after the day ends, as for `kev-day`.
- **GitHub advisories.** A week counts advisories in the GitHub Advisory Database with `type=reviewed`, a `published` date in the week (Monday to Sunday, UTC), a `github_reviewed_at` on or before the week end plus 7 days, and not withdrawn when counted. The count is made with the REST API (`GET /advisories`, filtered by `severity` or `ecosystem` for the keyed series) on or after that settle date. Each ecosystem is a whole package population, never a single package. Advisories are published under CC BY 4.0.
- **Volume.** About 35 EPSS, 5 KEV and 11 advisory questions resolve each week, on top of the existing families.

## Models

- **`stat.rw_robust`** (EPSS daily quantities). The forecast for the file dated *t* is the last value plus the median of the *h*-day changes over the last 60 same-model files (*h* = *t* minus the last file date). The spread is the normal whose 10–90 percentile span matches the empirical span of those changes (span / 2.5631, at least 1). This model was chosen on a walk-forward backtest over June 2023 to June 2025. It was then checked, unchanged, on July 2025 to December 2026, with CRPS skill +0.62 (total), +0.17 (≥ 0.01), +0.09 (≥ 0.1), +0.07 (≥ 0.5) and +0.09 (≥ 0.9) at the last-revision horizon. Six other candidates were tried on the same data. They are listed with their skill in the backtest record's `model_selection` section.
- **`stat.ewma_negbin`** (advisory weeks). A negative binomial whose mean is the exponentially weighted mean (α = 0.15) of the last 52 settled weeks, with variance equal to the mean squared deviation of the last 26 weeks from that mean, and at least 1.05 × the mean.
- **`kev-any-day`** uses the existing `kev-day` model. P = 1 − pmf(0).

## Method change for `epss-daily-ge-0p1`

From the effective date, new `epss-daily-ge-0p1` questions open with `stat.rw_robust` in place of `stat.linear_trend`. The live record of this family was 0 wins in 5 against the random walk. Questions opened before the effective date keep their model and are scored as issued. This change is logged in `corrections/2026-12-07-epss-daily-method-change.yaml` (kind `method_change`).

## Daily revisions

- From the effective date, every open question of the families above and of `kev-day` gets a new version of **both** series when the daily job recomputes a different forecast from newer data. The platform and the baseline always use the same data.
- Scoring is unchanged: the latest version of each series issued before the question closes counts.
- Every version stays on the chain with its issue time. For each scored forecast, the track record shows how long before close it was issued.
- **Effect on horizon.** The last EPSS revision is issued two days before close. It uses files dated up to three days before the target. The backtest reports both this horizon and the first-issue horizon (eight days).

## Backtest record

The walk-forward backtest behind these choices is published in `ledger-ops/backtests/2026-12-07-scale-families.json`. All 15,559 windows are in `…windows.jsonl`. Both files' SHA-256 go on the chain.

- The backtest follows section 4 of the 28 Nov rules: as-of data only, no LLM forecaster, and every window and the configuration published.
- It is labelled as a backtest wherever it appears. It is never added to the live scores.
- Summary of CRPS or Brier skill against the published baseline, with moving-block bootstrap 95% intervals:
  - EPSS daily, last revision: total +0.54, ≥ 0.01 +0.26, ≥ 0.1 +0.17, ≥ 0.5 +0.10, ≥ 0.9 +0.13. There are 1,232 windows each, Jun 2023 to Dec 2026.
  - `kev-any-day`: Brier skill +0.080 on 763 business days. It is level with a same-weekday frequency reference (−0.003).
  - `kev-day`: +0.055.
  - Advisory weeks: +0.04 to +0.28 across the 11 series, on 151 weeks each. The `rust` and `rubygems` series have intervals that include 0. Against a stronger negative-binomial reference (52-week mean and variance), skill is −0.02 to +0.22.
- **Known limits.**
  - Advisory history uses review times as the database records them today.
  - KEV history treats an entry as known from its `dateAdded`.
  - The selection period for `stat.rw_robust` overlaps the first half of its backtest. Only the second half (Jul 2025 to Dec 2026) is out of sample for the model choice.

## Third-party feed scoring

The same record scores FIRST EPSS as a third-party forecaster (FR-FOR-22 feed track). It is labelled as third-party, and the platform's own scores are kept separate from it. EPSS forecasts exploitation activity within 30 days. The only public proxy is a KEV listing within 30 days, which is a far narrower event, and the record states this target mismatch.

## Reporting

- Each new family is reported on its own at E1 and E2 and is also included in the total.
- A family with negative skill is shown as it is.
- The track record lists skill by family as well as by value kind.
