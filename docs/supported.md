# Supported sources

Secure Hub turns reports from security tools into canonical findings. The adapters share one
identity and reconciliation model, so repeated scans from the same tool update findings instead of
duplicating them.

For the CLI flags shared by every ingest command, see [Interface](interface.md). For the complete
canonical envelope, validation limits, and field-by-field adapter mappings, see
[Ingestion](ingestion.md).

## Supported formats

| Source | Input | Tool key |
| --- | --- | --- |
| security-audit-skill | `findings.json` from the six-phase or unit-review workflow | `security-audit-skill` |
| SARIF | SARIF 2.1.0 results from any scanner | `sarif:<driver>` |
| ARTEX | ARTEX task findings or a `format=json` export | `artex` |
| Aikido | JSON file from **Export all issues** | `aikido` |
| Trivy | Native JSON report from `trivy --format json` | `trivy` |
| Canonical envelope | Any tool that emits the shared ingest envelope | the envelope's `tool` value |

The target detail page's **Import findings** card accepts the same primary files and attaches
associated reports, SARIF, baseline, and coverage files to the resulting run.

## Common semantics

### Severity and unknown data

Missing or unrecognized source severity maps to `unscored` (not `info`). Decision packets route
`unscored`/unknown confidence to the `validate` lane and list unknown factors in the rationale.
`info` is reserved for explicitly informational source values.

### Vulnerability grouping and merge

Each finding row keeps its per-tool identity and raw occurrences. Every finding belongs to a
vulnerability record that is the unit of prioritization and duplicate consolidation. Accepting a
probable-duplicate link merges the two vulnerability records (findings remain separate and raw
occurrences are preserved); splitting selected findings into a new vulnerability is audited in
`vulnerability_events` and reversible by another merge. Aliases map tool/source fingerprints to the
resolved vulnerability.

### Coverage and verification

Runs may declare `run.coverage` subjects (file/package/url/asset/host/endpoint/repository/other,
with exact or prefix matching). Source-based tools with `run.scope` infer file-prefix coverage
marked `inferred`; otherwise coverage is unknown. A `verified` result from `rerun` or
`artex_retest` requires a `run_id` whose coverage includes the finding's active subject references;
otherwise it fails `409 coverage_insufficient` unless explicitly forced with a reason. `manual`
verification requires a note and is recorded as not coverage-backed.

### Decision and remediation endpoints

`GET /api/v1/queue` returns prioritized vulnerabilities with decision packets (lane, score,
matched rule, factors with source/as-of, owner, due date, recommended action, rationale).
`GET /api/v1/vulnerabilities/:id` returns members, events, context, plans, clusters, and packet.
`PUT /api/v1/vulnerabilities/:id/context` records exposure/reachability context with method,
source, confidence, and audit. `GET/PUT /api/v1/policy` reads/replaces the versioned policy and
recomputes packets. Remediation plans, clusters, and metrics are exposed under `/api/v1` and the
CLI (`queue`, `vulns`, `context`, `plan`, `clusters`, `policy`, `metrics`).

### Finding identity

A finding is unique per `(target, campaign, tool, identity_hash)`. `identity_hash` is
`sha256(tool + "\0" + source_fingerprint)` when the adapter supplies a fingerprint. Otherwise, the
fallback hashes normalized location, category, and title. Line numbers and timestamps never enter
the fallback identity.

Each adapter chooses the most stable identifier the source offers:

- **security-audit-skill** — trusts the report's fingerprint or finding id.
- **SARIF** — uses sorted `partialFingerprints` values when present; otherwise hashes rule id, URI,
  line, and message.
- **ARTEX** — computes a fingerprint from vulnclass, sorted assets, parameter, and name, because
  ARTEX finding ids are per task.
- **Aikido** — uses the exported issue id, so repeated exports update the same finding. Patched
  versions and vendor CVE ids populate `fix` and `advisory_ids` when present.
- **Trivy** — uses vulnerability ID, package name, package path, and target for vulnerabilities;
  rule ID, target, and start line for misconfigurations and secrets. Trivy `UNKNOWN` severity maps
  to `unscored`; fixed versions and vulnerability IDs populate `fix`/`advisory_ids`/`rule_id`.
- **Canonical envelope** — trusts `source_fingerprint` when supplied.

### Runs and reconciliation

Every ingest creates or updates a run with an `external_id` idempotency key. A run is `complete`,
`partial`, or `failed`.

On a **complete** run, findings previously seen for the same `(target, campaign, tool)` that are
absent from the run are marked `not_detected`. Their triage status and verification do not change.
A later detection clears the flag. If the finding was `fixed`, `resolved`, or `verified`, it reopens
with a `regressed` event. Partial and failed runs never reconcile.

Pass `--partial` or `--no-reconcile` on the CLI when a scan covers only part of the target. Some
adapters mark a run partial automatically when the source report indicates failed or incomplete
work.

### Status ownership

Tool status is adopted while `status_source = ingest`. Any manual change from the UI, API, or CLI
sets `status_source = hub`, and later ingests stop overwriting triage and verification. Descriptive
fields, such as severity, evidence, and remediation, always refresh from the latest run.

### Campaigns and targets

Targets represent repositories, applications, hosts, or other assets. Labels such as
`owner:platform` or `project:payments` group targets for filtering. Campaigns are branch-like keys;
`main` is seeded and is the default. Findings in a separate campaign are separate rows and never
affect `main`.

Ingest requires the target and campaign to exist unless you pass `--create-target` or
`--create-campaign`. The canonical API equivalent uses `target.create` and `campaign_create`.

## security-audit-skill

Both workflows are detected automatically from `findings.json`:

```bash
# Six-phase findings.json (array of confirmed, needs_validation, and rejected findings)
secure-hub ingest audit out/findings.json \
  --target acme-billing-api --create-target --target-kind repo \
  --label owner:platform --label project:payments \
  --source-ref "$(git -C ../acme-billing rev-parse HEAD)"

# Unit-review findings.json (object with findings and not_seen_again)
secure-hub ingest audit out/report/findings.json --target acme-billing-api
```

Use `--tool six-phase` or `--tool unit-review` to choose the adapter explicitly when auto-detection
is ambiguous.

The unit-review adapter marks the run partial automatically when `summary.units.failed > 0` and
honors `not_seen_again` entries from the report.

## SARIF

```bash
secure-hub ingest sarif audit.sarif --target acme-billing-api
```

The tool key is `sarif:<driver>` so different scanners do not reconcile each other's findings.
Severity comes from `properties["security-severity"]` when present, otherwise from the SARIF
`level`. Results with `suppressions` are imported as `risk_accepted`, and
`invocations[].executionSuccessful === false` marks the run partial.

## ARTEX

Pull a task's findings from a running ARTEX instance:

```bash
secure-hub ingest artex --task 42 \
  --target shop.acme.com \
  --artex-url http://localhost:8787 \
  --artex-token "$ARTEX_TOKEN"
```

Or read an ARTEX JSON export (`format=json`):

```bash
secure-hub ingest artex --export artex-findings.json --target shop.acme.com
```

ARTEX tasks are usually scoped scans rather than complete scans of a target. ARTEX ingestion skips
reconciliation by default. Add `--complete-scan` when the task covers the full scope and missing
findings should be marked not detected.

## Aikido

Import the JSON file from Aikido's **Export all issues** action:

```bash
secure-hub ingest aikido aikido-findings.json \
  --target acme-billing-api --create-target --target-kind repo
```

Aikido exports are complete snapshots of the issues in the export, so missing findings reconcile by
default. Pass `--partial` when importing an incomplete export.

## Trivy

Generate Trivy's native JSON report and ingest it directly:

```bash
trivy image --format json -o trivy-report.json acme-billing-api:latest
secure-hub ingest trivy trivy-report.json --target acme-billing-api
```

Vulnerabilities, misconfigurations, and secrets all map into canonical findings. The tool key is
`trivy`, distinct from generic Trivy SARIF (`sarif:trivy`). Complete reports reconcile missing Trivy
findings by default. Pass `--partial` when the scan was filtered with `--severity`,
`--ignore-unfixed`, or a subset of `--scanners`.

Trivy's `Status` field describes fix availability and does not map to the hub's triage status.
Imported findings start `open` with verification `not_assessed`. Misconfigurations with
`Status: PASS` are skipped, and `EXCEPTION` maps to `ignored`. Licenses, cryptographic findings,
and `.trivyignore` or VEX suppressions are not imported.

## Canonical envelope

Any tool can post the canonical run envelope directly with `POST /api/v1/ingest/runs`, or use the
CLI:

```bash
secure-hub ingest canonical envelope.json
```

A machine-readable JSON Schema is available at `GET /api/v1/schema/ingest`. See
[Ingestion](ingestion.md) for the envelope structure, validation limits, and target, campaign, and
run rules.
