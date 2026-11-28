# Pre-registration: scoring, resolution and evaluation rules (28 Nov 2026)

This document fixes the rules before the live questions resolve. Its SHA-256 goes on the public chain and is anchored externally with the next checkpoint. A later change needs a new pre-registration file and a corrections-log entry.

## 1. What is scored

- Every live public question that resolves.
  - For each question, two series are scored: the platform forecast (`series=platform`) and its baseline (`series=baseline`).
  - Only the latest version of each series issued before the question closes counts.
- A question that its source cannot answer is annulled, not dropped.
  - Every annulment counts in the published ambiguity rate.
  - An EPSS threshold question is annulled if the EPSS model version changes before its date.
- A forecast committed as a hash only is revealed within 30 days (automatically at 25 days). It is scored like any other forecast.
- If a committed forecast is ever withdrawn, it stays in the denominator and receives the worst score of its class over the same questions.

## 2. Scoring rules

| Class | Value | Primary rule | Secondary |
|---|---|---|---|
| Binary | probability | Brier | log score |
| Count (KEV) | discrete pmf | CRPS (exact, discrete) | log score, 90% interval coverage |
| Quantity (EPSS) | normal (mu, sigma) | CRPS (closed form) | log density |
| Share | beta (a, b) | CRPS | none |

- **Skill:** skill = 1 − mean score(platform) / mean score(baseline), computed per family over all resolved, non-annulled questions.
- **Reporting:** results are reported for each family and in total, together with the number of questions behind each.
- **Baselines** are the ones published with each question:
  - Trailing base rate (Poisson or pooled beta).
  - Random walk for EPSS quantities.
  - Seasonal naive, reported alongside.

## 3. Evaluation points (fixed now)

- **Checkpoint E1:** 8 weeks after 28 Nov 2026, on 23 Jan 2027. Report every family with at least 5 resolved questions.
- **Checkpoint E2:** 26 weeks after 28 Nov 2026, on 29 May 2027.
- **Success**, per family, means skill > 0 against the baseline at E2.
- **Results go out as they are.** A family with negative skill is shown, not hidden or redefined (CG-MVP-01 risk M-02).
- **Model changes** apply only to questions opened after the change. Each change gets a corrections-log entry of kind `method_change`.

## 4. Backtest rules (for every backtest published after this date)

- **As-of data only.** A request for data dated after the window's issue time raises an error.
- **Walk-forward parameters**, fitted only on windows whose outcomes were known at issue.
- **Knowledge-cutoff rule.** No forecaster whose knowledge cutoff is on or after the resolution date (FR-FOR-20). The LLM forecaster is never backtested.
- **Disclosure.** Publish every window, the configuration, and the report hash.

## 5. What the ledger will not do

- Questions never name a vendor, product, threat actor or private individual. They never reward an attack and never involve money.
- Records are never deleted or overwritten. Corrections are appended entries.
