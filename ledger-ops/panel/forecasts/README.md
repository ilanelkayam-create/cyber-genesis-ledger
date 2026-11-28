# Panel forecast submissions

One YAML file per member per submission, added by pull request. The daily ledger job reads each file once.

```yaml
member_id: pm-07
submitted_at: 2026-12-02T10:00:00Z
forecasts:
  - question: d1-kev-additions-wk-2026-12-07-ge-5
    p: 0.62
    rationale: "Two vendors have open advisories with public exploit code."
  - question: d1-epss-ge-0p1-2027-01-04
    q10: 11
    q50: 14
    q90: 19
```

Binary questions take `p` (0.01 to 0.99). Numeric questions take `q10`, `q50` and `q90`. Each forecast is committed
to the ledger as a hash and revealed after 25 days, once a second person approves it.
