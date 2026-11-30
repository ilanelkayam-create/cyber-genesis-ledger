# Pre-registration: attack-watch follow-up questions (30 Nov 2026)

This document adds one question family to the live ledger, opened automatically when the attack watch confirms an alert. It changes no rule in `2026-11-28-scoring-and-backtest-rules.md`: the scoring, baselines, annulment, reveal and evaluation rules there apply unchanged, and so do the evaluation points E1 (23 Jan 2027) and E2 (29 May 2027). Like that document, its SHA-256 goes on the public chain and is anchored with the next checkpoint.

## Why

The attack watch (`tools/attack_watch.py`, every 5 minutes in the public repository) records large AI-enabled and quantum-related attacks on a named industry or country, with a source for each finding. A confirmed alert is a claim that something changed. This family puts a number on the record, before the fact, for how much official attention that sector or country will get over the next 90 days, and scores it against a persistence baseline.

## The family

| Family | Question | Window | Platform model | Baseline |
|---|---|---|---|---|
| `watch-official-90d` | Items from the official agency feeds the watch reads (CISA advisories, CISA KEV, UK NCSC, Canada CCCS) that the watch tags with the alert's kind and with the sector, or the country, by retrieval date | 90 days from the day after opening | Negative binomial. Mean 0.5 + 1.5 × the matching official items of the last 30 days; variance 2 × mean + 1 | Poisson at 3 × the matching official items of the last 30 days (floor 0.25) |

- **Trigger.** A confirmed alert (an official agency or two or more independent publishers) first seen in the last 7 days. For each of the alert's kinds, one question for its first named sector and one for its first named country.
- **Limits.** One open question per (kind, sector or country); at most 4 new questions a day. Questions close at the start of the window, so every forecast is issued before it.
- **Resolution.** From the public append-only archive `docs/watch/archive/YYYY-MM.jsonl` in `ilanelkayam-create/cyber-genesis-ledger`, snapshotted two days after the window ends. Each archive line carries its `rules_version`.
- **Annulment.** A question is annulled if any archive line in its window carries a rules version other than the one recorded when it opened. A change to the watch's matching rules therefore never moves an open question; it voids it, and the annulment counts in the ambiguity rate.
- **Safety (FR-FOR-05).** The count is of institutional publications over all official items (several hundred in 90 days), not of attacks on one target. No question names a victim, vendor, product, actor or person; the window is 90 days (not H-08); there is no money link. Every question also passes the platform's automatic checks before it opens, and a question that fails them is not opened.
- **Known weakness [A].** The platform model has no history behind it on the first day. It is a stated rule, not a fitted one; the backtest becomes possible after 90 days of archive. It is reported as its own family at E1 and E2, with whatever skill it has.
