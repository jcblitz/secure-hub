# Ingestion

The hub accepts one canonical run envelope over `POST /api/v1/ingest/runs`. The CLI adapts each
tool's native output into this envelope and posts it with a bearer token that has the `ingest`
scope. The server stores raw occurrences for provenance but never parses tool files itself.

A machine-readable JSON Schema for the envelope is available at
`GET /api/v1/schema/ingest` (public), generated from the shared zod contract.

## Uploading from the target screen

The target detail page has an **Import findings** card. It uploads one findings file plus any
associated audit output and creates a normal run, so re-imports, reconciliation, campaigns and
status rules are identical to the CLI path.

- **Primary findings file** (one per import):
  - `findings.json` from the six-phase workflow
  - `findings.json` from the unit-review workflow
  - a SARIF 2.1.0 file if no `findings.json` is present
  - an ARTEX JSON export if neither is present
  - an Aikido **Export all issues** JSON file if none of the above is present
  - a Trivy JSON report (`trivy ... --format json`) if none of the above is present
- **Associated artifacts** (anything else in the same upload):
  - `FINAL-REPORT.md`, `REPORT.md`, `FINDINGS-DETAIL.md`, `NEEDS-VALIDATION.md` → `report`
  - `baseline.json` → `baseline`
  - `coverage-ledger.json` → `coverage`
  - additional `.sarif` files → `sarif`
  - other `.json`/text files → `other`

The primary file is parsed with the same shared adapters as the CLI. Every uploaded file is stored
in `run_artifacts` with its name, content type, size and kind, and appears on the run detail page
(`GET /api/v1/runs/:id/artifacts/:artifactId`).

Limits: `.json`, `.sarif`, `.md`, `.markdown` and `.txt` only; 10 MB per file, 25 MB per upload,
30 MB per request. Two files that both look like primary findings are rejected; import one run at a
time and attach the rest as artifacts. Upload validation runs before ingestion, so a rejected
upload does not create a run.

## Canonical envelope

```json
{
  "tool": "security-audit-skill",
  "tool_version": "2026.12",
  "target": {
    "slug": "acme-billing-api",
    "create": false,
    "name": "Acme Billing API",
    "kind": "repo",
    "external_ref": "https://github.com/acme/billing-api",
    "labels": ["owner:platform", "project:payments"],
    "criticality": "high",
    "owner": "platform",
    "environment": "prod"
  },
  "campaign": "main",
  "campaign_create": false,
  "run": {
    "external_id": "01J8Z3K4Q9",
    "source_ref": "git:8f1c2d3",
    "status": "complete",
    "started_at": "2026-12-12T10:00:00Z",
    "completed_at": "2026-12-12T11:30:00Z",
    "scope": ["src/"],
    "coverage": {
      "subjects": [
        { "kind": "file", "key": "src", "match": "prefix" }
      ]
    },
    "summary": { "units_failed": 0 }
  },
  "findings": [
    {
      "source_id": "sqli-search",
      "source_fingerprint": "sqli-search",
      "title": "Error-based SQL injection in the search API",
      "description": "The q parameter is concatenated into SQL.",
      "root_cause": "src/api/search.ts:42",
      "intended_behavior": "Bind q as a parameter.",
      "impact": "Cross-tenant disclosure.",
      "category": "sql-injection",
      "cwe": ["CWE-89"],
      "advisory_ids": ["CVE-2024-9143"],
      "rule_id": "sql-injection",
      "fix": {
        "available": true,
        "versions": ["1.0.12"],
        "package": "path-to-regexp",
        "ecosystem": "npm"
      },
      "severity": "high",
      "confidence": "high",
      "status_hint": "confirmed",
      "verification_hint": "not_assessed",
      "location": {
        "kind": "source",
        "file": "src/api/search.ts",
        "line": 42
      },
      "assets": [
        { "kind": "url", "value": "https://api.acme.com/search?q=" }
      ],
      "evidence": { "trace": [], "items": [] },
      "execution": {
        "attacker_perspective": "Authenticated tenant user",
        "payloads": ["' OR 1=1--"],
        "instructions": ["GET /search?q=%27%20OR%201%3D1--"],
        "observed_result": "All rows returned"
      },
      "remediation": {
        "strategy": "Use a parameterized query.",
        "code_changes": [
          { "file_name": "src/api/search.ts", "fixed_code": "db.query('... $1', [q])" }
        ]
      },
      "conditions": [
        { "kind": "authentication_level", "description": "Any tenant user" }
      ],
      "severity_detail": {
        "likelihood": { "score": "high", "reason": "Public endpoint" },
        "impact": { "score": "high", "reason": "Disclosure" },
        "overall_severity": "high"
      },
      "source_verdict": "confirmed",
      "source_metadata": { "check": { "verdict": "confirmed" } },
      "raw": {}
    }
  ],
  "not_detected_fingerprints": [],
  "metadata": { "files": ["findings.json"] }
}
```

### Decision, coverage, and canonical field additions

- **Severity `unscored`**: missing or unrecognized source severity maps to `unscored`, not `info`.
  Explicit `informational`/`info` source values still map to `info`. Decision packets treat
  unscored severity as unknown (`validate` lane), never as low risk.
- **Finding additions** (all optional): `advisory_ids` (normalized CVE/GHSA/OSV IDs used for
  KEV/EPSS matching), `rule_id` (detector rule key for trust calibration), `fix` (`available`,
  `versions`, `package`, `ecosystem`, `purl`, `notes` used for remediation plans and fix factors).
  Adapters populate these where the source provides them; evidence/remediation fallbacks are also
  derived for existing sources.
- **Target context additions**: `target.criticality` (`critical|high|medium|low|unknown`),
  `target.owner`, `target.environment` (`prod|staging|dev|test|unknown`). On create, provided
  values are stored. On an existing target, ingest does not overwrite operator-owned context.
  Factor derivation falls back to labels when explicit fields are unknown: `criticality:*`/`tier:*`,
  `owner:*`, `env:*`/`environment:*`.
- **Run coverage**: `run.coverage.subjects[]` (`kind`: file/package/url/asset/host/endpoint/
  repository/other; `key`; `match`: `exact|prefix`) declares what the run covered. If absent, the
  hub infers file prefix subjects from `run.scope` only for source-based runs
  (`security-audit-skill`, `sarif:*`) and marks them `source: inferred`. Otherwise coverage is
  unknown. Run detail/API exposes normalized subjects and source. Coverage gates verification:
  see below.
- **Verification fields**: `POST /findings/:id/verification` and
  `secure-hub findings verify` accept `run_id`, `force`, and `reason`. `verified` results with
  method `rerun`/`artex_retest` require a `run_id` whose coverage includes every active subject
  reference of the finding's vulnerability; otherwise the request fails with `409
  coverage_insufficient` unless `force: true` with a non-empty `reason`. `manual`/`other`
  verification requires a note or reason and is stored with `coverage_ok=false`. Every verification
  stores `run_id`, `coverage_ok`, `force`, and `reason` for audit and metrics.
- **Vulnerability linkage**: each new finding gets a vulnerability record (1:1 by authority
  identity initially). Accepted duplicate links merge vulnerabilities and move member findings;
  split moves selected findings into a new vulnerability. Aliases preserve tool/fingerprint
  remapping. Merge/split events are recorded in `vulnerability_events`.
- **Decision packets**: derived rows in `decision_packets` store policy id/version, lane,
  rank score, matched rule, all factor facts (bucket, known, source, as-of, confidence, detail),
  lifecycle, confidence, owner, due date, recommended action, and explanation. Packets are
  recomputed after ingest, triage, verification, merge/split, context change, target context
  update, intel sync, and policy update. Factor buckets/points and default lane rules are defined
  in `packages/contracts/src/decisions.ts`.
- **Remediation context** (separate endpoints, not ingest): exposure/reachability/dependency scope
  context with method/source/confidence/audit; remediation plans with action, validation, rollback,
  effort; feedback events feed detector trust and metrics.

### Validation limits

- Request body: 10 MB.
- Findings per request: 5,000.
- Titles/descriptions/evidence are length-capped by the shared zod schema. Oversized input is
  rejected with a `validation_error` that names the field.

### Target and campaign rules

- `target.slug` must exist unless `target.create=true`.
- `target.labels` are created and attached when provided.
- `campaign` must exist unless `campaign_create=true`; `main` is seeded and protected.
- Unknown targets/campaigns return `400` with `target_not_found` / `campaign_not_found`.

### Run semantics

- `run.external_id` is the idempotency key; re-posting the same key updates the run rather than
  creating a second one.
- `run.status`:
  - `complete` — the tool covered its declared scope; missing findings are reconciled.
  - `partial` — the tool had failures or the scope is incomplete; reconciliation is skipped.
  - `failed` — no findings are trusted; reconciliation is skipped.
- Ingest transactions for the same `(target, campaign, tool)` are serialized with a Postgres
  advisory lock.

### Identity

`identity_hash = sha256(tool + "\0" + source_fingerprint)` when a fingerprint is supplied.
Otherwise the fallback hashes normalized location, category and title:

```
source_fingerprint → trusted when present
location           → file path (no line), URL origin+path (no query), or asset label
category           → lowercased/normalized
title              → lowercased, whitespace-collapsed
```

Line numbers, columns and timestamps are attributes, not identity. A finding is unique per
`(target, campaign, identity_hash)`.

### Reconciliation

On a complete run for `(target, campaign, tool)`:

1. Findings with `detection_state = detected` whose `last_seen_run_id` is not this run become
   `not_detected` with a timestamp and a `not_detected` event.
2. Status and verification do not change.
3. A later run that reports the finding clears the flag (`re_detected` event). If the finding was
   `fixed`/`resolved` or `verified`, it is reopened to `confirmed` / `unverified` with a
   `regressed` event.
4. A run that actively reports a `fixed`/`resolved`/`verified` finding also reopens it, even if it
   was never marked not-detected. A tool status that itself says `fixed` (for example a historical
   ARTEX record) is not treated as an active report.

### Status and verification hints

- New findings take `status_hint` and `verification_hint` from the adapter, defaulting to `open`
  and `not_assessed`.
- While `status_source = ingest`, later ingests may update status/verification from the tool.
- Any human/agent change sets the source to `hub`; later ingests stop overwriting it.
- Descriptive fields (title, severity, evidence, remediation, locations) always refresh.

## Adapter mappings

### security-audit-skill, six-phase

Input: `findings.json` array defined by
`security-audit-skill/skills/security-audit/report-schema.json`.

| Input | Canonical |
| --- | --- |
| `fingerprint` | `source_fingerprint` / `source_id` |
| `verdict: confirmed` | `status_hint: confirmed`, `verification_hint: not_assessed` |
| `verdict: needs_validation` | `status_hint: open`, `verification_hint: blocked` |
| `verdict: rejected` | `status_hint: false_positive` |
| `severity.overall_severity` | `severity` (`informational` → `info`) |
| `confidence.score` | `confidence` |
| `root_cause` / `claimed_root_cause` | `root_cause` |
| `trace` / `evidence` / `conditions` | `evidence`, `conditions`, `location` |
| `execution` | `execution` |
| `remediation` | `remediation` |

### security-audit-skill, unit-review

Input: `report/findings.json` from `merge-units.cjs` (object with `findings`, `summary.units`,
`not_seen_again`, `commit`).

| Input | Canonical |
| --- | --- |
| `id` | `source_fingerprint` / `source_id` |
| `file` / `line` | `location` |
| `category` / `cwe` | `category` / `cwe` |
| `check.verdict: confirmed` | `confirmed` |
| `check.verdict: primitive` | `open` + `blocked` |
| `check.verdict: refuted or not-security` | `false_positive` |
| `check.verdict: unclear or absent` | `open` + `not_assessed` |
| `not_seen_again[].id` | `not_detected_fingerprints` |
| `summary.units.failed > 0` | run `status: partial` |
| `commit` | `run.source_ref` |

### SARIF 2.1.0

- Tool key: `sarif:<driver-name>` (for example `sarif:semgrep`).
- Fingerprint: sorted `partialFingerprints` values; otherwise a hash of rule id, URI, line and
  message.
- Severity: `properties["security-severity"]` when present (9+ critical, 7+ high, 4+ medium, >0
  low), otherwise `level` (error/high, warning/medium, note/low). Missing/unmapped severity is
  `unscored`.
- Results with `suppressions` are imported as `risk_accepted`.
- `invocations[].executionSuccessful === false` marks the run partial.

### ARTEX

Input: array (or paginated `{items}` / `{findings}`) of ARTEX `FindingDTO` objects, either pulled
from `GET /api/exploration/findings?task=<id>` or from a `format=json` export.

| ARTEX | Canonical |
| --- | --- |
| `vulnclass` / `name` / `summary` | category / title / description |
| `severity` | severity |
| `status` | mapped 1:1 (`pending→open`, `in_progress→in_progress`, `confirmed→confirmed`, `fixed→fixed`, `resolved→resolved`, `false_positive`, `ignored`, `duplicate`, `risk_accepted`) |
| `verification_status` | mapped 1:1; `false_positive` verification moves the finding to status `false_positive` |
| `assets[]` | `assets` + `location` |
| `finding_id` | `source_id` |
| `vulnclass + sorted asset labels + param_id + name` | computed `source_fingerprint` |

Because ARTEX finding IDs are per-task, the computed fingerprint is what keeps re-runs of the same
target stateful. A rename in ARTEX can create a new finding; use probable-duplicate links to
connect it if needed.

ARTEX tasks are scoped scans by default, so the CLI treats them as non-reconciling. Pass
`--complete-scan` only when the task covered the entire target scope.

### Aikido

Input: the array of issues from Aikido's **Export all issues** action (also accepts an object with
`issues`, `findings` or `items`).

| Aikido | Canonical |
| --- | --- |
| `id` | `source_id` / `source_fingerprint` (`aikido:<id>`) |
| `rule` | title and category (fallback `rule_id`) |
| `severity` / `severity_score` | severity (`critical`, `high`, `medium`, `low`, `info`) |
| `status` | `open`, `confirmed`, `in_progress`, `fixed`, `resolved` (`closed`), `ignored` (`snoozed`), `false_positive`, `risk_accepted`, `duplicate` |
| `ignored_at` / `closed_at` / `snooze_until` | infer `ignored` / `resolved` when status is `open` |
| `cwe_classes` | cwe |
| `affected_file` / `start_line` | location |
| `affected_package` / `installed_version` / `patched_versions` | evidence and remediation |
| `code_repo_name` / `container_repo_name` / `domain_name` / `virtual_machine_name` | assets and source metadata |
| `rule_id`, `type`, `attack_surface`, SLA and detection timestamps | evidence and source metadata |

Aikido exports are treated as complete runs so findings missing from the export are reconciled. Use
`--partial` (or the UI's partial checkbox) when the export covers only part of the target. Aikido
issue ids are stable across exports, so re-importing updates the same finding.

### Trivy

Input: Trivy's native JSON report (`trivy image|fs|repo --format json`) with `SchemaVersion` >= 2.
Reports may contain vulnerabilities, misconfigurations and secrets in one file. Trivy SARIF remains
supported by the generic SARIF adapter as `sarif:trivy`; native JSON ingestion uses the separate
`trivy` tool key, so do not mix the two formats for the same target and campaign unless a duplicate
is acceptable.

| Trivy | Canonical |
| --- | --- |
| `VulnerabilityID` + `PkgName` + `PkgPath` + result `Target` | vulnerability `source_id` / `source_fingerprint` |
| `AVDID` / `ID` + `Target` + `CauseMetadata.StartLine` | misconfiguration `source_id` / `source_fingerprint` |
| `RuleID` + `Target` + `StartLine` | secret `source_id` / `source_fingerprint` |
| `Title` / `Description` | title / description |
| `Severity` (`CRITICAL`…`UNKNOWN`) | severity (`UNKNOWN` → `unscored`) |
| `CweIDs` | cwe |
| `Result.Target` / `Result.Class` | location (source file for config/lang/secret, asset for OS packages) |
| `PkgName`, `InstalledVersion`, `FixedVersion`, `Status` | evidence, source metadata and upgrade remediation |
| `PkgIdentifier.PURL`, `CVSS`, `SeveritySource`, `References`, `DataSource`, `Layer` | evidence and severity detail |
| `CauseMetadata`, `Resolution`, `Namespace` | misconfiguration location, evidence and remediation |
| `Secrets[].RuleID`, `Category`, `StartLine`, `EndLine` | secret title/category/location/evidence (raw `Match`/`Code` are not copied) |

Trivy reports are treated as complete runs, so findings missing from the report are reconciled. Use
`--partial` (or the UI's partial checkbox) when the scan was filtered with `--severity`,
`--ignore-unfixed`, a subset of `--scanners`, or otherwise covers only part of the target. Trivy's
`Status` field describes fix availability (`fixed`, `affected`, `will_not_fix`, etc.) and never maps
to the hub's triage status; imported findings start `open` with verification `not_assessed`.

Misconfigurations with `Status: PASS` are skipped; `EXCEPTION` maps to `ignored`. Licenses,
cryptographic findings and `ExperimentalModifiedFindings` (`.trivyignore`/VEX suppressions) are not
imported in this version. A valid clean report with no findings is still a complete run.

## CLI exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Unexpected error |
| 2 | Usage or validation error |
| 3 | Authentication or connection failure |
| 4 | Run accepted, but the source tool reported an incomplete run (failed units, unsuccessful SARIF invocation, or `--partial` given for a tool failure) |

## Raw provenance

Every (run, source id) pair is stored in `finding_occurrences` with the original raw payload and a
`detected` flag. The finding detail page shows run history, and `GET /runs/:id` lists the
occurrences recorded by a run.
