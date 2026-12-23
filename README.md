# Secure Hub

A centralized security findings and remediation hub. It ingests results from source audits
([security-audit-skill](https://github.com/cloudflare/security-audit-skill)),
infrastructure pentests ([ARTEX](https://github.com/BaaRai/ARTEX)), Aikido exports, Trivy JSON
reports — plus any tool that can emit the canonical envelope — into one stateful Postgres store,
then exposes them through a web UI, a REST API, and a CLI that agents can use to remediate and
verify findings.

This project lives in `secure-hub/` and treats the sibling `ARTEX` and `security-audit-skill`
checkouts as read-only references for formats and status semantics.

## What it does

- **Stateful ingestion.** A repeated scan updates the same finding instead of duplicating it. A
  finding missing from a complete run is flagged `not detected`; its triage status stays put until
  someone verifies the fix.
- **Targets and labels.** Repositories and infrastructure assets are targets; labels such as
  `owner:platform` or `project:payments` group them for filtering.
- **Campaigns.** Campaigns are branch-like keys. `main` is the default; findings in an experimental
  campaign never affect main.
- **Two-axis tracking.** A triage status (`open`, `confirmed`, `in_progress`, `fixed`, `resolved`,
  `false_positive`, `risk_accepted`, `duplicate`, `ignored`) and a separate verification status
  (`not_assessed`, `unverified`, `verified`, `blocked`, `failed`).
- **Probable duplicate links.** When two tools report the same defect, the hub suggests a
  cross-tool link. Records stay separate; a human or agent accepts or dismisses the suggestion.
- **Target-screen import.** Upload `findings.json` from a target page, or a SARIF, ARTEX, Aikido
  or Trivy JSON report, and attach the audit's report, SARIF, baseline and coverage files to the
  resulting run.
- **Agent ready.** REST endpoints, a CLI, and copy-paste remediation / verification prompts with a
  stable finding handle.

## Quick start (Docker Compose)

Requirements: Docker with Compose.

```bash
cp .env.example .env
# edit .env: set POSTGRES_PASSWORD, AUTH_SECRET, ADMIN_EMAIL, ADMIN_PASSWORD
docker compose up -d --build
```

Open <http://localhost:3000> and sign in with the `ADMIN_EMAIL` / `ADMIN_PASSWORD` from `.env`.
Migrations and the operator account are applied automatically on first start.

Load the demo dataset (optional but recommended for a first look):

```bash
docker compose exec hub npm run db:seed:demo -w @secure-hub/hub
```

The demo creates two targets, four labels, two campaigns, source and ARTEX findings, a
`not detected` finding, a verified fix, and a probable-duplicate suggestion.

## Local development

Requirements: Node.js 22+, Docker (for Postgres).

```bash
cp apps/hub/.env.example apps/hub/.env.local   # DATABASE_URL points at localhost:5432
docker compose up -d db
npm install
npm run db:migrate
npm run db:seed
npm run db:seed:demo      # optional
npm run dev
```

The app reads `apps/hub/.env.local`. Docker Compose reads the root `.env` for Postgres and the
hub container.

Build everything:

```bash
npm run build             # Next.js production build
npm run build -w @secure-hub/cli
```

## CLI

Create an API token in **Settings → API tokens**, then either export `SECURE_HUB_URL` and
`SECURE_HUB_TOKEN` or save them:

```bash
node packages/cli/dist/index.js login --url http://localhost:3000 --token shk_...
```

(After `npm link` or installing the workspace, the binary is simply `secure-hub`.)

### Ingest security-audit-skill

Both workflows are auto-detected from `findings.json`:

```bash
# six-phase findings.json (array of confirmed / needs_validation / rejected)
secure-hub ingest audit out/findings.json \
  --target acme-billing-api --create-target --target-kind repo \
  --label owner:platform --label project:payments \
  --source-ref "$(git -C ../acme-billing rev-parse HEAD)"

# unit-review findings.json (object with findings + not_seen_again)
secure-hub ingest audit out/report/findings.json --target acme-billing-api
```

`--partial` (or `--no-reconcile`) skips the not-detected reconciliation for an incomplete run.
The unit-review adapter does this automatically when `summary.units.failed > 0`, and honors
`not_seen_again`.

### Ingest ARTEX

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

ARTEX tasks are usually **scoped scans**, not complete scans of a target, so ARTEX ingestion does
not mark other findings not-detected by default. Add `--complete-scan` when the task really is the
full scope and reconciliation should run.

### Ingest SARIF

```bash
secure-hub ingest sarif audit.sarif --target acme-billing-api
```

The tool key is `sarif:<driver>` (for example `sarif:semgrep`) so different scanners do not
reconcile each other's findings.

### Ingest Aikido

Import the JSON file from Aikido's **Export all issues** action:

```bash
secure-hub ingest aikido aikido-findings.json --target acme-billing-api --create-target --target-kind repo
```

Aikido exports are complete snapshots of the issues in the export, so missing findings are
reconciled by default. Pass `--partial` when importing an incomplete export. The same file can be
uploaded from the target screen's **Import findings** card.

### Ingest Trivy

Generate Trivy's native JSON report and ingest it directly:

```bash
trivy image --format json -o trivy-report.json acme-billing-api:latest
secure-hub ingest trivy trivy-report.json --target acme-billing-api
```

Trivy vulnerabilities, misconfigurations and secrets all map into canonical findings. The tool key
is `trivy`, distinct from generic Trivy SARIF (`sarif:trivy`). Complete reports reconcile missing
Trivy findings by default; pass `--partial` when the scan was filtered (for example with
`--severity`, `--ignore-unfixed` or a subset of `--scanners`). The same JSON report can be uploaded
from the target screen's **Import findings** card.

### Query and update

```bash
secure-hub findings list --campaign main --status open --severity high
secure-hub findings show <id> --json
secure-hub findings status <id> in_progress --note "starting remediation"
secure-hub findings verify <id> --result verified --method rerun --note "audit clean at HEAD"
secure-hub findings note <id> "deployed to staging"
secure-hub prompt <id> --task remediate
secure-hub prompt <id> --task verify
```

### REST ingestion

The CLI posts the same canonical envelope that any tool can send:

```bash
curl -sS -X POST http://localhost:3000/api/v1/ingest/runs \
  -H "Authorization: Bearer $SECURE_HUB_TOKEN" \
  -H "Content-Type: application/json" \
  --data @envelope.json
```

See [docs/ingestion.md](docs/ingestion.md) for the envelope and adapter mappings,
[docs/agent-workflow.md](docs/agent-workflow.md) for an end-to-end remediation loop, and
[docs/ai-harness.md](docs/ai-harness.md) for the proposed AI harness and agent task runtime
design.

## Core semantics

### Identity

A finding is unique per `(target, campaign, tool, identity_hash)`.

- security-audit-skill fingerprints/ids are trusted.
- SARIF uses `partialFingerprints` when present.
- ARTEX findings get a computed fingerprint from vulnclass, sorted assets, parameter and name,
  because ARTEX finding ids are per-task.
- Aikido findings use the exported issue id, so repeated exports update the same finding.
- Trivy vulnerabilities use a fingerprint from vulnerability ID, package name, package path and
  target; misconfigurations and secrets use rule ID, target and start line.
- The generic fallback hashes normalized location, category and title; line numbers and timestamps
  never enter the fallback identity.

### Runs and re-runs

Every ingest is a run with an `external_id` (idempotency key). Re-posting the same run updates it
without duplicating events. A run is `complete`, `partial` or `failed`.

On a **complete** run, findings previously seen for the same `(target, campaign, tool)` that are
absent are marked `not_detected`. Their status and verification do not change. A later active
detection clears the flag; if the finding was `fixed`/`resolved` or `verified`, it is reopened with
a `regressed` event. Partial runs never reconcile.

### Status ownership

Tool status is adopted while `status_source = ingest`. Any manual change (UI, API, CLI) sets it to
`hub`, and later ingests stop overwriting it. A later scan that actively reports the finding still
reopens a `fixed`/`verified` finding; descriptive fields always refresh from the latest run.

### Campaigns

Ingest requires the campaign to exist, or `campaign_create=true` / `--create-campaign`. `main` is
seeded. Findings in another campaign are separate rows; nothing is shared or promoted in this
version.

## UI

- **Findings** — stat cards, severity chips, search, status / verification / tool / target / label /
  detection filters, sort, and group views by target and label.
- **Finding detail** — evidence, attack path, reproduction, remediation, severity rationale,
  activity timeline, run history, verification history, probable duplicates, status/verification
  controls, and copy-prompt buttons.
- **Targets** — labels, per-campaign counts, recent runs, findings, and an **Import findings**
  card that accepts `findings.json`, SARIF, ARTEX, Aikido or Trivy JSON plus associated
  report/SARIF/baseline/coverage files.
- **Campaigns**, **Runs**, **Labels**, **Settings** (API tokens, ARTEX base URL). Run detail shows
  the uploaded artifacts with download links.

## REST API

All routes are under `/api/v1`; authenticate with `Authorization: Bearer <token>` or the operator
session cookie.

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/ingest/runs` | Ingest a canonical run envelope |
| POST | `/targets/:slug/import` | Upload findings + associated artifacts from the target screen |
| GET | `/runs/:id/artifacts/:artifactId` | Download an uploaded run artifact |
| GET | `/findings` | List/filter findings |
| GET | `/findings/stats` | Stat-card counts |
| GET | `/findings/:id` | Detail + agent context |
| PATCH | `/findings/:id` | Status / verification / note |
| POST | `/findings/:id/verification` | Record a verification |
| POST | `/findings/:id/notes` | Add a timeline note |
| GET | `/findings/:id/prompt?task=remediate\|verify` | Agent prompt (text) |
| POST | `/findings/:id/links/:linkId/decision` | Accept/dismiss a duplicate link |
| GET | `/findings/export?format=json\|csv` | Export filtered findings |
| GET/POST | `/targets`, `/targets/:slug` | Target catalog |
| GET/POST | `/campaigns`, `/campaigns/:slug` | Campaign catalog |
| GET/POST | `/labels`, `/labels/:name` | Label catalog |
| GET | `/runs`, `/runs/:id` | Ingestion history |
| GET/POST/DELETE | `/tokens`, `/tokens/:id` | Operator API tokens |
| GET/PATCH | `/settings` | ARTEX base URL / runtime settings |
| GET | `/health` | Liveness + DB check |

## Project layout

```
secure-hub/
  apps/hub/                 Next.js UI + REST API + Postgres schema
    drizzle/                SQL migrations
    scripts/migrate.mjs     Migration runner (runs at container start)
    src/db/                 Drizzle schema, client, seeds
    src/lib/ingest/         Upsert, reconciliation, link suggestions
    src/lib/findings/       Findings queries, events, prompts
    src/lib/catalog/        Targets, campaigns, labels, runs, settings
    src/app/(main)/         UI routes
    src/app/api/v1/         REST routes
    test/integration/       Postgres integration tests
  packages/contracts/       Shared zod schemas, adapters, identity, linking
  packages/cli/             `secure-hub` CLI
  fixtures/                 Example findings for each supported format
  docs/                     Ingestion and agent workflow details
```

## Tests

```bash
npm run typecheck
npm test                     # contracts unit tests + workspace tests
npm run test:integration     # needs Postgres on localhost:5432 (TEST_DATABASE_URL)
npm run test:e2e             # browser test; needs the demo seed and a running hub
```

The integration suite creates `securehub_test`, resets its schema, and exercises idempotency,
reconciliation, regression reopening, campaign isolation and campaign validation.

The Playwright suite uses the installed Google Chrome by default (`E2E_CHANNEL` overrides), signs in
with `E2E_EMAIL` / `E2E_PASSWORD`, opens a finding, checks campaign isolation, and imports
`findings.json` + SARIF from a target page. Load the demo data first (`npm run db:seed:demo`) and
keep the hub running at `E2E_BASE_URL` (default `http://localhost:3000`). The import test creates a
throwaway `e2e-import-*` target; delete it from the database if you do not want test data.

## Security notes

- The operator account is seeded once from `ADMIN_EMAIL` / `ADMIN_PASSWORD`; change the password
  in your environment before exposing the hub.
- API tokens are random 32-byte values shown once and stored as SHA-256 hashes; revoke them in
  Settings.
- Ingested finding content is untrusted. Markdown is rendered without raw HTML, payloads are shown
  as inert text, and nothing from a finding is executed.
- Agent prompts never embed a token; they reference `SECURE_HUB_URL` / `SECURE_HUB_TOKEN` or the
  saved CLI config.
- Run the hub behind TLS (a reverse proxy) when it is not on localhost.

## Known limits (v1)

- Single operator; no per-user roles.
- Campaigns isolate but do not compare or promote.
- ARTEX ingestion is on-demand (CLI/API); there is no webhook receiver or MCP server yet. The
  canonical ingest endpoint can be called by either later.
- Findings from different tools are linked, never merged.
