# Secure Hub

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE.md)

A self-hosted security findings and remediation hub for security teams and coding agents.

Security findings arrive from source audits, infrastructure pentests, dependency scanners,
configuration scanners, and SaaS security tools. Each tool has its own format, repeated scans
create duplicate noise, and triage state and verification history are scattered across tickets and
chat. Coding agents have no stable, machine-readable handle for the work.

Secure Hub normalizes those reports into one stateful Postgres store. Repeated scans update the
same finding instead of duplicating it, triage and verification stay separate, and the web UI, REST
API, and CLI expose the same finding to people and agents.

## What you get

- **Stateful ingestion.** A repeated scan updates the same finding. A finding missing from a
  complete run is flagged `not detected`, while its triage status waits for a human or agent to
  verify the fix.
- **Targets, labels, and campaigns.** Group repositories and infrastructure assets with labels,
  and isolate work on branch-like campaigns so experiments never affect `main`.
- **Two-axis tracking.** Triage status (`open`, `confirmed`, `in_progress`, `fixed`, `resolved`,
  `false_positive`, `risk_accepted`, `duplicate`, `ignored`) is separate from verification status
  (`not_assessed`, `unverified`, `verified`, `blocked`, `failed`).
- **Decision-first priority queue.** Every vulnerability gets a decision packet with lane
  (`act_now`, `fix_now`, `verify`, `validate`, `plan`, `monitor`, `accept`), score, owner, due date,
  recommended action, and an explanation built from stored factors and policy version. Unknown
  severity is `unscored`, never silently `info`.
- **Exploit intel and context.** KEV/EPSS sync with as-of dates, target criticality/environment/
  owner, exposure/reachability context, and fix metadata change ranking through a versioned,
  explainable policy. Rules remain deterministic factor buckets and points.
- **Cross-tool consolidation.** When two tools report the same defect, Secure Hub suggests a link.
  Accepting the link merges the vulnerability grouping while preserving both tool findings and raw
  occurrences; split restores separate vulnerabilities with a full audit trail.
- **Coverage-aware verification.** Runs can declare or infer coverage of files, packages, URLs, and
  assets. Rerun verification requires a run that covers the finding subject, or an explicit forced
  override with a recorded reason; manual verification is flagged as not coverage-backed.
- **Remediation plans and metrics.** Structured plans (upgrade dependency, patch, rotate secret,
  investigate) include validation and rollback; feedback events feed detector trust, calibration,
  and program metrics (verified-fix rate, false-closure rate, KEV/exposed MTTR, risk reduced per
  effort hour, coverage).
- **Upload and ingest.** Import `findings.json` or a SARIF, ARTEX, Aikido, or Trivy JSON report from
  a target page, or send reports from CI with the CLI or REST API.
- **Agent ready.** Every finding has a stable UUID, REST and CLI access, and generated remediation
  and verification prompts with the target repository and acceptance criteria.

Supported formats are documented in [Supported sources](docs/supported.md).

## Screenshots

| Findings dashboard | Finding detail |
| --- | --- |
| ![Findings dashboard](docs/assets/findings.jpeg) | ![Finding detail](docs/assets/finding-detail.jpeg) |

![Target import](docs/assets/target-import.jpeg)

Replace the placeholder files in `docs/assets/` with real screenshots.

## Quick start

### Docker Compose

Requirements: Docker with Compose.

1. Copy the environment template:

   ```bash
   cp .env.example .env
   ```

2. Set strong values for `POSTGRES_PASSWORD`, `AUTH_SECRET`, `ADMIN_EMAIL`, and `ADMIN_PASSWORD`
   in `.env`. `PUBLIC_BASE_URL` defaults to `http://localhost:3000`.

3. Start the hub:

   ```bash
   docker compose up -d --build
   ```

4. Open <http://localhost:3000> and sign in with the `ADMIN_EMAIL` and `ADMIN_PASSWORD` from
   `.env`.

Migrations and the operator account run automatically on first start.

### Load the demo data

Load the demo dataset for a first look at targets, campaigns, findings, and duplicate links:

```bash
docker compose exec hub npm run db:seed:demo -w @secure-hub/hub
```

The demo creates two targets, four labels, two campaigns, source and ARTEX findings, a
`not detected` finding, a verified fix, and a probable duplicate suggestion.

### Connect the CLI

Create an API token in **Settings → API tokens**, then build and sign in the CLI:

```bash
npm install
npm run build -w @secure-hub/cli
node packages/cli/dist/index.js login \
  --url http://localhost:3000 --token shk_...
```

Run `npm link` from `packages/cli` to add the `secure-hub` binary to your PATH. You can also set
`SECURE_HUB_URL` and `SECURE_HUB_TOKEN` in the environment.

## Query and update

The CLI mirrors the UI and REST API:

```bash
secure-hub findings list --campaign main --status open --severity high
secure-hub findings show <id> --json
secure-hub findings status <id> in_progress --note "starting remediation"
secure-hub findings verify <id> --result verified --method rerun --note "audit clean at HEAD"
secure-hub findings note <id> "deployed to staging"
secure-hub prompt <id> --task remediate
secure-hub prompt <id> --task verify
```

Ingest a report with the CLI:

```bash
secure-hub ingest sarif audit.sarif --target acme-billing-api
```

Send the same data directly with `POST /api/v1/ingest/runs`, or upload it from the target screen.
See [Interfaces](docs/interface.md) for every CLI command, UI screen, and REST endpoint.

## How it works

A finding is unique per `(target, campaign, tool, identity_hash)`. Every ingest creates or updates
a run with an idempotency key. Complete runs reconcile findings that disappeared, while partial
runs leave earlier findings alone. A later scan that reports a fixed or verified finding reopens it
with a regression event.

Tool status is adopted until a person or agent changes it in the UI, API, or CLI. After that, the
finding's triage and verification belong to the hub and later ingests stop overwriting them.

See [Supported sources](docs/supported.md) for the full identity, reconciliation, and status rules.

## Documentation

- [Supported sources](docs/supported.md) — formats, adapters, identity, reconciliation, and
  per-tool semantics for security-audit-skill, SARIF, ARTEX, Aikido, Trivy, and the canonical
  envelope.
- [Interfaces](docs/interface.md) — CLI reference, web UI tour, and REST API endpoints.
- [Ingestion](docs/ingestion.md) — canonical envelope schema, upload limits, validation rules, and
  field-by-field mappings.
- [Agent workflow](docs/agent-workflow.md) — end-to-end remediation and verification loop for
  coding agents.
- [AI harness design](docs/ai-harness.md) — proposed agent task runtime design.
- [Universal vulnerability model](docs/universal-vulnerability-model.md) — proposed source-format-agnostic model for weaknesses, vulnerabilities, and findings.
- [Prioritization and remediation proposal](docs/prioritization-remediation-proposal.md) — proposal to maximize prioritization and remediation value with a decision-first policy, enrichment, and verification loop.
- [Prioritization implementation plan](intent/prioritization-remediation/high-level-intent.md) — reviewable vision and phased execution plan (with low-level plan and traceability).

## Development

Requirements: Node.js 22 or later and Docker for Postgres.

```bash
cp apps/hub/.env.example apps/hub/.env.local   # DATABASE_URL points at localhost:5432
docker compose up -d db
npm install
npm run db:migrate
npm run db:seed
npm run db:seed:demo      # optional
npm run dev
```

The app reads `apps/hub/.env.local`. Build the app and CLI with:

```bash
npm run build
npm run build -w @secure-hub/cli
```

Run the checks:

```bash
npm run typecheck
npm test                     # contracts and workspace unit tests
npm run test:integration     # needs Postgres on localhost:5432 (TEST_DATABASE_URL)
npm run test:e2e             # browser tests; needs the demo seed and a running hub
```

The integration suite creates `securehub_test`, resets its schema, and exercises idempotency,
reconciliation, regression reopening, campaign isolation, and campaign validation. The Playwright
suite signs in, opens a finding, checks campaign isolation, and imports `findings.json` and SARIF
from a target page.

## Project layout

```text
apps/hub/                 Next.js UI, REST API, and Postgres schema
  drizzle/                SQL migrations
  src/db/                 Drizzle schema, client, and seeds
  src/lib/ingest/         Upsert, reconciliation, and duplicate-link suggestions
  src/lib/findings/       Findings queries, events, and prompts
  src/lib/catalog/        Targets, campaigns, labels, runs, and settings
packages/contracts/       Shared zod schemas, adapters, identity, and linking
packages/cli/             `secure-hub` CLI
fixtures/                 Example reports for each supported format
docs/                     Guides, reference, and design notes
```

## Security notes

- Change `ADMIN_PASSWORD` and `AUTH_SECRET` before exposing the hub outside localhost.
- API tokens are random 32-byte values shown once and stored as SHA-256 hashes. Revoke them in
  **Settings**.
- Treat ingested finding content as untrusted. Markdown renders without raw HTML, payloads appear
  as inert text, and finding content is never executed.
- Agent prompts never embed a token. They reference `SECURE_HUB_URL` and `SECURE_HUB_TOKEN`, or the
  saved CLI configuration.
- Put the hub behind TLS with a reverse proxy when it is not on localhost.

## Limits

- Single operator account; no per-user roles.
- Campaigns isolate findings but do not compare or promote between campaigns.
- ARTEX ingestion runs on demand from the CLI or API; there is no webhook receiver or MCP server.
- Findings from different tools remain separate assertion rows; accepting a duplicate link or
  merging vulnerabilities is audited and reversible via split. Merge/split require an operator or
  agent action; nothing auto-merges.
- Exposure/reachability context is operator/API/import supplied or declared by tools; automatic
  runtime/call-graph reachability enrichment is not built in yet.
- E2E browser tests need a running hub, demo seed, and Playwright browser; see `tests/e2e`.

## License

Secure Hub is available under the [MIT License](LICENSE.md).
