# Interfaces

Secure Hub exposes the same findings through a CLI, a web UI, and a REST API. All three paths share
the same ingest, reconciliation, status, and verification rules.

## CLI

### Install and build

The CLI is a workspace package and is not published to npm. Build it from the repository:

```bash
npm install
npm run build -w @secure-hub/cli
```

Run it directly:

```bash
node packages/cli/dist/index.js --help
```

Or add the `secure-hub` binary to your PATH:

```bash
(cd packages/cli && npm link)
```

### Authenticate

Create an API token in **Settings → API tokens**. Tokens use the `read`, `ingest`, and `write`
scopes and are shown once.

Save the hub URL and token:

```bash
secure-hub login --url http://localhost:3000 --token shk_...
```

Or set them in the environment for any command:

```bash
export SECURE_HUB_URL=http://localhost:3000
export SECURE_HUB_TOKEN=shk_...
```

Every command also accepts `--url` and `--token` to override the saved configuration and
environment. Use `secure-hub status` to check connectivity and credentials.

### Ingest findings

```bash
secure-hub ingest <audit|sarif|aikido|trivy|artex|canonical> [file...] --target TARGET_SLUG
```

The `--target` flag is required except for `canonical`, where the envelope carries the target. The
following options apply to every ingest command:

| Option | Purpose |
| --- | --- |
| `--campaign <slug>` | Campaign key. Defaults to `main`. |
| `--create-target` | Create the target when it does not exist. |
| `--target-name <name>` | Display name for a new target. |
| `--target-kind <kind>` | `repo`, `web`, `api`, `host`, `network`, `mobile`, or `other`. |
| `--label <label...>` | Attach one or more labels to the target. |
| `--create-campaign` | Create the campaign when it does not exist. |
| `--source-ref <ref>` | Commit SHA or scan reference stored on the run. |
| `--run-id <id>` | Idempotency key for the run. |
| `--tool-version <version>` | Version of the reporting tool. |
| `--partial` | Mark the run partial and skip not-detected reconciliation. |
| `--no-reconcile` | Skip reconciliation for this run. |
| `--dry-run` | Print the envelope summary without posting it. |
| `--json` | Print machine-readable output. |

Each subcommand also accepts its own options:

- `ingest audit` accepts `--tool auto|six-phase|unit-review`.
- `ingest aikido` accepts `--export <file>`.
- `ingest artex` accepts `--task <id>`, `--export <file>`, `--artex-url <url>`,
  `--artex-token <token>`, and `--complete-scan`.
- `ingest sarif`, `ingest trivy`, `ingest audit`, and `ingest aikido` read from standard input when
  you pass `-` as the file.

For input formats and adapter behavior, see [Supported sources](supported.md).

### Query and update findings

```bash
secure-hub findings list --campaign main --status open --severity high
secure-hub findings show <id> --json
secure-hub findings status <id> in_progress --note "starting remediation"
secure-hub findings verify <id> --result verified --method rerun --note "audit clean at HEAD"
secure-hub findings note <id> "deployed to staging"
secure-hub prompt <id> --task remediate
secure-hub prompt <id> --task verify
```

`findings list` filters:

| Option | Purpose |
| --- | --- |
| `--target <slug>` | Filter by target. |
| `--campaign <slug>` | Filter by campaign. Defaults to `main`. |
| `--label <label...>` | Filter by target label. |
| `--status <status>` | Filter by triage status. |
| `--verification <status>` | Filter by verification status. |
| `--severity <severity>` | Filter by severity. |
| `--tool <tool>` | Filter by source tool key. |
| `--q <query>` | Search title, description, category, or target. |
| `--detection <state>` | Filter by `detected` or `not_detected`. |
| `--has-links` | Show only findings with duplicate links. |
| `--sort <sort>` | Sort by `severity`, `last_seen`, `first_seen`, or `title`. |
| `--page <n>` | Page number. |
| `--page-size <n>` | Page size. The maximum is 200. |
| `--json` | Print JSON. |

`findings status` accepts one of `open`, `confirmed`, `in_progress`, `fixed`, `resolved`,
`false_positive`, `risk_accepted`, `duplicate`, or `ignored`. `findings verify` accepts
`--result verified|failed|blocked` and `--method rerun|artex_retest|manual|other`.

### Manage targets, campaigns, and labels

```bash
secure-hub targets list
secure-hub targets create --slug acme-billing-api --name "Acme Billing API" \
  --kind repo --external-ref https://github.com/acme/billing-api \
  --label owner:platform --label project:payments
secure-hub campaigns list
secure-hub campaigns create --slug experiment --name "Experiment"
secure-hub labels list
secure-hub labels create owner:platform
```

All catalog commands accept `--json` for machine-readable output.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Unexpected error |
| 2 | Usage or validation error |
| 3 | Authentication or connection failure |
| 4 | Run accepted, but the source tool reported an incomplete run, or `--partial` was given for a tool failure |

## Web UI

Sign in with the operator account seeded from `ADMIN_EMAIL` and `ADMIN_PASSWORD`.

- **Findings** — stat cards, severity chips, search, status, verification, tool, target, label,
  and detection filters, sorting, and group views by target and label.
- **Finding detail** — evidence, attack path, reproduction, remediation, severity rationale,
  activity timeline, run history, verification history, probable duplicate links,
  status and verification controls, and copy-prompt buttons.
- **Targets** — labels, per-campaign counts, recent runs, findings, and the **Import findings**
  card. The card accepts `findings.json`, SARIF, ARTEX, Aikido, or Trivy JSON, plus associated
  report, SARIF, baseline, and coverage files.
- **Campaigns** — campaign catalog and counts.
- **Runs** — ingestion history and run detail, including uploaded artifacts with download links.
- **Labels** — label catalog and target and finding counts.
- **Settings** — API tokens, ARTEX base URL, and command examples.

## REST API

Routes are under `/api/v1`. Authenticate with `Authorization: Bearer <token>` or the operator
session cookie. Bearer tokens need the scope listed in the endpoint table: `ingest` for creating
runs and uploads, `write` for changes, and `read` for queries. Token and settings endpoints require
an operator session cookie.

### Endpoints

| Method | Path | Scope | Purpose |
| --- | --- | --- | --- |
| POST | `/ingest/runs` | `ingest` | Ingest a canonical run envelope |
| POST | `/targets/:slug/import` | `ingest` | Upload findings and associated artifacts |
| GET | `/schema/ingest` | public | JSON Schema for the canonical envelope |
| GET | `/health` | public | Liveness and database check |
| GET | `/findings` | `read` | List and filter findings |
| GET | `/findings/stats` | `read` | Stat-card counts |
| GET | `/findings/export?format=json\|csv` | `read` | Export filtered findings |
| GET | `/findings/:id` | `read` | Finding detail and agent context |
| PATCH | `/findings/:id` | `write` | Change status, verification, or add a note |
| POST | `/findings/:id/verification` | `write` | Record a verification result |
| POST | `/findings/:id/notes` | `write` | Add a timeline note |
| GET | `/findings/:id/prompt?task=remediate\|verify` | `read` | Agent prompt as plain text |
| POST | `/findings/:id/links/:linkId/decision` | `write` | Accept or dismiss a duplicate link |
| GET | `/runs` | `read` | Ingestion history |
| GET | `/runs/:id` | `read` | Run detail |
| GET | `/runs/:id/artifacts/:artifactId` | `read` | Download an uploaded run artifact |
| GET, POST | `/targets` | `read`, `write` | List or create targets |
| GET, PATCH | `/targets/:slug` | `read`, `write` | Get or update a target |
| POST | `/targets/:slug/labels` | `write` | Attach labels to a target |
| GET, POST | `/campaigns` | `read`, `write` | List or create campaigns |
| PATCH | `/campaigns/:slug` | `write` | Update a campaign |
| GET, POST | `/labels` | `read`, `write` | List or create labels |
| PATCH, DELETE | `/labels/:name` | `write` | Update or delete a label |
| GET, POST | `/tokens` | operator session | List or create API tokens |
| DELETE | `/tokens/:id` | operator session | Revoke an API token |
| GET, PATCH | `/settings` | operator session | Read or update runtime settings |
| POST | `/auth/login`, `/auth/logout` | session | Sign in or sign out |
| GET | `/auth/me` | session | Current operator session |

### Ingest a canonical envelope

The CLI posts the same envelope that any tool can send:

```bash
curl -sS -X POST http://localhost:3000/api/v1/ingest/runs \
  -H "Authorization: Bearer $SECURE_HUB_TOKEN" \
  -H "Content-Type: application/json" \
  --data @envelope.json
```

See [Ingestion](ingestion.md) for the envelope fields, limits, and adapter mappings, and
[Agent workflow](agent-workflow.md) for an end-to-end remediation and verification loop.
