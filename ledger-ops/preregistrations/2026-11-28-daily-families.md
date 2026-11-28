# Pre-registration: three more short-horizon question families (28 Nov 2026)

This document adds three question families to the live ledger. It changes no rule in `2026-11-28-scoring-and-backtest-rules.md`: the scoring, baselines, annulment, reveal and evaluation rules there apply unchanged, and so do the evaluation points E1 (23 Jan 2027) and E2 (29 May 2027). Like that document, its SHA-256 goes on the public chain and is anchored with the next checkpoint.

## Why

There are about 60 open questions. At the current rate, resolutions are too few for skill per family to say much by E1. Daily and weekly families add about 13 scored platform forecasts a week, each with its baseline. This increases the scored record without lengthening any horizon.

## The families

| Family | Question | Horizon | Platform model | Baseline |
|---|---|---|---|---|
| `kev-day` | KEV additions with a given `dateAdded` (business days, Monday to Friday) | next 7 days | Negative binomial for that weekday. The mean is half the same-weekday mean over 26 weeks plus half over 52 weeks. The variance comes from the same weekday over 52 weeks. | Poisson at the mean of all business days in the last 90 days |
| `kev-ransom-wk` | KEV additions in an ISO week whose `knownRansomwareCampaignUse` is "Known" | next 10 weeks | Negative binomial. The mean is half the last 13 weeks plus half the last 52 weeks. | Poisson at the 52-week mean |
| `epss-ge-day` | CVEs with EPSS ≥ 0.1 in the daily file of a given date | next 7 days | Normal, from a linear trend on the last 14 daily files of the same model version | Normal random walk from the last file |

- **Resolution.** A `kev-day` or `kev-ransom-wk` question resolves from the first KEV snapshot taken at least two days after the window ends. An `epss-ge-day` question resolves from that date's daily file.
- **Annulment.** An `epss-ge-day` question is annulled if the file's `model_version` differs from the one recorded when the question opened.
- **Weekends.** Weekends are excluded from `kev-day`, because KEV additions are made on business days [A].
- **Backtest of `kev-day`.** This was walk-forward, one business day ahead, using as-of data only, over 1 Jan 2025 to 27 Nov 2026. It covered 497 windows. The mean CRPS was 0.739 for the platform model and 0.784 for the baseline, which is a CRPS skill of +0.057.
- **Reporting.** Each family is reported on its own at E1 and E2 and is also included in the total. A family with negative skill is shown as it is.
