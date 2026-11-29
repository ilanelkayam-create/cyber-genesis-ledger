# Pre-registration: Cyber Predictions Accountability Index, grading method v1 (28 Nov 2026)

This document fixes how the Cyber Predictions Accountability Index (CG-MOAT-01 move M2, FR-FOR-22) grades published cyber predictions. Its SHA-256 goes on the public chain and is anchored externally with the next checkpoint, before the first edition is published. A later change needs a new pre-registration file and a corrections-log entry of kind `method_change`.

## 1. What is in scope

- A **prediction** is a forward-looking statement about cyber security, published with a date by an organisation, in a report, press release or official blog post that anyone can read.
- Each prediction is recorded with: the publisher, the publisher type, the document title, the publication date, a link, a short verbatim quote (at most 40 words), the target period, and the metric or event it concerns.
- Publisher types: `big_tech` (cloud and platform companies), `security_vendor`, `analyst_firm`, `research_org` (non-profit, academic or industry body), `insurer`, `public_body`.
- Out of scope: predictions about named individuals; predictions that reward attacks (FR-FOR-05); statements written as goals or advice rather than as expectations; and anything behind a paywall that we could not read in full.
- A prediction must be published before the midpoint of its target period. One sentence that makes several linked claims is recorded once, and graded on all of them.
- A prediction is included when a researcher finds it while reading a publisher's prediction document. The index does not search for each publisher's best or worst predictions. When a document holds more predictions than we record, we record them in the order in which they appear.

## 2. Resolvability grade

Every prediction gets exactly one grade.

| Grade | Name | Rule |
|---|---|---|
| R0 | Not scorable | No measurable quantity or identifiable event, or no time frame. Example: "AI will reshape the threat landscape." |
| R1 | Directional | A measurable quantity or a type of event, a time frame, and a direction (rise, fall, first occurrence, becomes common), but no threshold. Example: "Ransomware attacks on healthcare will increase in 2024." |
| R2 | Specific | A threshold, amount or clearly identifiable event, and a deadline. Example: "By 2025, 45% of organisations will have experienced a software supply-chain attack." |

A prediction also records whether it states a **probability** (`probability_stated: true`, with the value).

Where a prediction is borderline, the lower grade is used.

Words of estimative probability count as stated probabilities, at these midpoints (the UK PHIA yardstick, as used by the NCSC): remote 0.025, highly unlikely 0.15, unlikely 0.30, realistic possibility 0.45, likely 0.65, highly likely 0.85, almost certain 0.95. An interval forecast with a confidence level (for example a 90% interval) is graded on whether the outcome fell inside the interval, with the confidence level as its probability; a stated point forecast without an interval is `partly_correct` when the outcome is within 25% of it and `incorrect` otherwise.

## 3. Outcome

Outcomes are assessed only for R1 and R2 predictions whose target period has ended.

| Outcome | Rule |
|---|---|
| `correct` | Public evidence shows that the predicted event happened, or that the quantity moved as predicted (R1) or met the threshold (R2), within the target period. |
| `partly_correct` | The direction was right but the threshold was missed by no more than 25% of its value, or the event happened only in part (for example in fewer sectors than predicted). |
| `incorrect` | Public evidence shows that the prediction did not come true. |
| `undetermined` | No public, citable evidence can settle it. These count in a published "unverifiable" rate. |
| `open` | The target period has not ended. |

- Each assessed outcome cites at least one public source that was published after the target period started. The source is recorded with the prediction.
- A predicted increase is judged against the publisher's own metric where it gave one, and otherwise against an independent public series named in the record.
- An outcome is set by one grader and checked by a second reviewer before publication. Disagreements resolve to the less favourable outcome for the claim (`undetermined` over `correct`).

## 4. Scores

- **Resolvability rate:** the share of predictions graded R1 or R2, and the share graded R2, by publisher type and by year.
- **Hit rate:** among assessed R1 and R2 predictions (`correct`, `partly_correct`, `incorrect`), the share `correct`, with `partly_correct` counted as half. A Wilson 95% interval is reported with every rate.
- **Assertion Brier score:** a prediction without a stated probability is treated as asserted with probability 1, so its Brier score is 0 if `correct`, 0.25 if `partly_correct`, and 1 if `incorrect`. Where a probability was stated, the normal Brier score is used. This rewards publishers who state honest probabilities.
- **Unverifiable rate:** `undetermined` as a share of R1 and R2 predictions whose period has ended.
- Every number is published with the count behind it. A cell with fewer than 5 predictions is shown as "n < 5", with no rate.

## 5. Publication

- **Edition 1** publishes aggregates by publisher type and year, the method, and the full list of anonymised records (publisher replaced by its type and a stable code).
- The full named dataset is committed now as a SHA-256 in the edition's manifest, and therefore on the chain. It is published after legal review, and after each named publisher has been sent its own grades at least 14 days in advance with an invitation to reply. A reply that shows a grading error leads to a corrections-log entry. A disagreement is published next to the grade.
- The dataset is re-graded each year. A new edition never edits an earlier one. It adds new predictions and updates `open` outcomes, and each change shows in the corrections log.

## 6. What the index does not claim

- It does not measure the quality of a publisher's products or research.
- A prediction recorded as `R0` is not wrong. It is unscorable, which is the point the index makes: most published cyber predictions cannot be checked.
- Cyber Genesis forecasts are scored in the same public ledger under stricter rules (pre-registration of 28 Nov 2026, scoring and backtest rules).
