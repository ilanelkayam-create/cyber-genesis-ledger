# Pre-registration: expert panel and hybrid series (28 Nov 2026)

This document adds three kinds of series to the live ledger. It is fixed before the first panel forecast. It
changes no rule in `2026-11-28-scoring-and-backtest-rules.md`. The scoring rules there apply unchanged: Brier
and log score for binary questions, CRPS for numeric ones. So do the reveal rules and the evaluation points E1
(23 Jan 2027) and E2 (29 May 2027). Its SHA-256 goes on the public chain with the next checkpoint.

## Series

| Series | Who | Disclosure | Rule |
|---|---|---|---|
| `panel.<member_id>` | One panel member | Committed (hash only); revealed after 25 days with a second person's approval | Binary: `p` in [0.01, 0.99]. Numeric: q10, q50 and q90, stored as a normal with mean q50 and sigma (q90 − q10) / 2.563 |
| `panel` | Aggregate | Revealed | Median of the members' latest forecasts once at least 3 members have forecast the question. Numeric: median of means and median of sigmas |
| `hybrid` | Aggregate | Revealed | Binary: mean of `panel` and `platform` probabilities. Count PMF: 50/50 mixture of the platform PMF and the discretised panel normal. Normal or beta: moment-matched 50/50 mixture |

A new aggregate is issued only when the members' latest forecasts change it. The score of a series is the score
of its latest version before the question closes, exactly as for `platform`.

## Eligibility

- Only questions in `ledger-ops/panel/questions.yaml`, while they are open.
- A forecast submitted after the question closes is rejected (PANEL-E006).
- A member does not forecast a question whose resolution data comes from their employer (PANEL-E003).
- A member needs active consent (PANEL-E002). After withdrawal, past forecasts stay on the chain under the pseudonym.

## Comparison reported at E1 and E2

- Mean score of `panel`, `hybrid`, `platform` and `baseline` on the questions where all four exist.
- Paired bootstrap intervals for the differences, using the same method as the platform-versus-baseline comparison.
- Individual members' scores only for members with at least 10 resolved questions, and only under the display choice each member made.
