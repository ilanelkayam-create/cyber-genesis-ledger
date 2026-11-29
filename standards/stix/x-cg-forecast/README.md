# STIX 2.1 extension: `x-cg-forecast` (scored, ledger-committed cyber forecasts)

**Status: draft 1.0.0, prepared for submission to the OASIS CTI TC (28 Nov 2026).** Spec basis: FR-FOR-24 and FR-API-05.

## What it is

A STIX 2.1 **new SDO**, declared through an `extension-definition`, for a probabilistic forecast about a cyber-security quantity or event. STIX can say what *is*: a vulnerability, an attack pattern, an intrusion set. It has no object for a calibrated statement about what *will be*, with a resolution criterion that can be checked and a score.

Every `x-cg-forecast` is committed before the event in a public, append-only ledger. The ledger's checkpoints are time-stamped externally (OpenTimestamps on Bitcoin and RFC 3161 TSAs), so a consumer can verify that the forecast existed before the outcome. Anyone can check this at <https://github.com/ilanelkayam-create/cyber-genesis-ledger>.

**Fallback for consumers that do not know the new type.** Each forecast also comes with a standard `note`. The note states the forecast in words, references the forecast by id in `object_refs`, and carries the `cg-ledger-ref` **property extension** (ledger entry and record hash). A TIP that drops unknown types still keeps a verifiable note.

## Files

| Path | Contents |
|---|---|
| `objects/extension-definition-x-cg-forecast.json` | Extension definition for the new SDO (`extension_types: ["new-sdo"]`) |
| `objects/extension-definition-cg-ledger-ref.json` | Extension definition for the note property extension (`extension_types: ["property-extension"]`) |
| `objects/identity.json` | The creator identity (Neo Ideas Holdings) |
| `objects/marking-tlp-clear.json` | The TLP:CLEAR marking used on all objects |
| `schemas/<extension-definition id>.json` | JSON Schema (draft 2020-12), one per extension definition. Named by the extension definition's id, with `additionalProperties: false` and arrays `minItems ≥ 1`, as the Extension Definition Policy asks |
| `examples/ledger-bundle.json` | A real bundle generated from the live public ledger by `tools/stix_export.py` (6 forecasts with their notes) |

The `schema` property of each extension definition points at `schemas/` in the public ledger repository. That folder is mirrored there by `tools/mirror_public.sh`.

## Properties of `x-cg-forecast` (beyond the STIX common properties)

| Property | Type | Required | Meaning |
|---|---|---|---|
| `issued_at` | timestamp | yes | Issue time of this forecast version |
| `forecast_version` | integer ≥ 1 | yes | Revision number. A revision is a new STIX version of the same id |
| `question_text` | string | yes | The question as frozen at publication |
| `question_type` | enum | yes | `binary`, `categorical`, `quantity`, `distribution` |
| `resolution_criterion` | string | yes | Exactly what resolves the question |
| `resolution_source` | string | yes | The public source that resolves it (for example `cisa-kev`) |
| `close_time`, `resolve_after` | timestamp | yes | When forecasting closes; when resolution happens |
| `series_kind` | string | yes | `platform` (the forecast) or `baseline` (the pre-registered baseline it is scored against) |
| `probability` | number in (0, 1) | binary | |
| `class_probabilities` | list of `{key, p}` | categorical | |
| `quantiles` | 7 × `{q, value}` | quantity | q = 0.05, 0.1, 0.25, 0.5, 0.75, 0.9, 0.95 |
| `unit` | string | quantity, distribution | |
| `cdf_url` | URI | distribution | |
| `status` | enum | yes | `open`, `closed`, `resolved`, `annulled`. Committed-only forecasts are never emitted |
| `outcome` | string | when resolved | |
| `ledger_record_hash` | `sha256:<hex>` | yes | Hash of the canonical ledger record. This is the verification anchor |
| `ledger_entry` | string of digits | no | Ledger sequence number |
| `about_refs` | list of STIX ids | no | Subjects, for example `attack-pattern` or `vulnerability` objects |

**Ids.** The ids are UUIDv5 over the ledger record hash, so the same forecast always gets the same STIX id across exports. STIX 2.1 says SDO ids SHOULD use UUIDv4. We deviate on purpose and say so here, because deterministic ids let any party regenerate and check a bundle from the public ledger. [U: confirm the TC's view.]

## How to regenerate and check

```bash
python tools/stix_export.py ledger-public/public out.json          # whole ledger
python tools/stix_export.py ledger-public/public out.json --limit=6
pytest tests/test_stix_export.py                                    # validates every object against the schemas
```

## Submission route (OASIS)

Under the STIX Extension Definition Policy v1.0 (Committee Note Draft 01, 31 March 2025):

- Extensions can live in the TC's Common Object Repository (COR), in an alternative repository, or privately.
- Inclusion in the COR is at the TC's discretion, requires a TC vote, and requires signing the OASIS CLA.
- Proposals from outside the TC go to the comment list, **cti-comment@lists.oasis-open.org**.
- COR repository: `oasis-open/cti-stix-common-objects`. Maintainers are Emily Ratliff (IBM) and Rich Piazza (MITRE). The CLA is at cla-assistant.io/oasis-open/Open-Repo-admin.
- Contributing "does not imply it will be included in a future version".

Until the TC votes, this extension is published in our own public repository (the "alternative repository" location), and consumers can use it today. The submission email is in `docs/moat/stix-submission.md`.

Unverified [U]: the exact folder layout of extension specifications in the COR repository (the listing could not be read in this session). The EDP describes a directory `<object>-<first three hex characters of the UUID>`, assigned by the TC on inclusion, with documentation, a schema named by the extension definition id, and an `examples/` directory. This package follows that shape.
