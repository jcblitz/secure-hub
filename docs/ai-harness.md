# AI harness and agent task runtime

Status: proposal (not implemented). Last updated: 2026-12-13.

This document describes how to add an AI harness to secure-hub: a background runtime that
takes findings from the hub, runs agents against the target and the reporting tool, and records
evidence back through the existing run, verification and event paths.

The harness is not a feature inside the Next.js app. It is a worker service with its own task
queue, sandbox and audit trail. The hub remains the source of truth for findings and status.

## Goals

- Verify fixes with an independent agent that re-runs the originating detector.
- Remediate findings in a target workspace and open a reviewable change.
- Add AI judgment where it is cheap and useful: triage, severity rationale, CWE mapping,
  duplicate explanations, owner routing and campaign summaries.
- Keep every AI action attributable, reproducible and bounded.
- Never let a model's prose alone change a finding to `verified`.

## Design principles

1. **Detector-first, LLM-second.** The agent orchestrates tools and explains evidence. The
   detector output, ingested as a normal run, decides whether a finding is still present.
2. **Separate agents for remediation and verification.** A fresh session and a fresh checkout.
   The verifier does not see the remediator's conversation, notes or workspace state.
3. **Untrusted content stays untrusted.** Findings, target repositories, test output and tool
   output may all contain adversarial instructions. Policy lives in trusted channels; data is
   passed as data with no authority.
4. **Least privilege.** The sandboxed agent gets no hub credential, no production credential and
   no network unless the task explicitly needs it. The worker, not the agent, writes to the hub.
5. **Deterministic adjudication.** A validator compares the agent's report with the ingested
   detector run. The validator, not the model, produces the verification result.
6. **Every AI output is a suggestion unless it is backed by evidence.** Triage never mutates
   tool-authored fields. Verification is recorded only from a validated evidence bundle.
7. **Isolation is not optional.** Agent runs execute untrusted code and untrusted instructions;
   each run gets a disposable sandbox with hard caps.

## Task taxonomy

Use the lightest harness that can do the job. Three execution modes:

| Task | Mode | Typical work | Authority |
| --- | --- | --- | --- |
| Triage, severity/CWE suggestions, duplicate rationale, owner routing, campaign summaries | Single Messages API call with structured outputs; Message Batches for backfills | Read finding JSON and evidence; emit a typed suggestion object | Suggestion only; a human or explicit rule accepts it |
| Verification | Claude Agent SDK run in a read-only sandbox | Check out the fixed ref, re-run the reporting tool, reproduce where possible, emit an evidence bundle | Worker records a verification after deterministic validation |
| Remediation | Claude Agent SDK run in a writable sandbox | Read the code, implement a minimal fix, add tests, run them, emit a patch and test log | Worker records `in_progress` / `fixed`; change goes to a branch/PR, never auto-merged |

The Claude Agent SDK (`@anthropic-ai/claude-agent-sdk`) supplies the coding-agent harness:
built-in file and shell tools, subagents, hooks and permission controls, and session management.
It runs on infrastructure you control, which is what a self-hosted security hub needs for private
repositories and authorized test targets. SDK details and current option names:
<https://code.claude.com/docs/en/agent-sdk>.

Managed Agents is the alternative when you do not want to operate sandboxes: Anthropic hosts the
agent loop and a per-session container. It is in beta and reaching private repositories or
internal test targets may require custom tools or a self-hosted environment. The task and
evidence contracts in this document are harness-neutral either way.

## Architecture

```text
┌──────────────┐   enqueue    ┌───────────────────┐   claim    ┌───────────────────────┐
│ Hub UI / API │ ───────────▶ │ agent_tasks (PG)  │ ◀───────── │ Worker (apps/worker)  │
│ CLI          │              │ lease + heartbeat │            │ queue loop            │
└──────────────┘              └───────────────────┘            └───────────┬───────────┘
        ▲                                                                  │
        │ REST (agent token)                                               │ spawn per task
        │                                                                  ▼
┌───────┴──────────────┐    ingest run + verification      ┌───────────────────────────┐
│ Hub REST API         │ ◀──────────────────────────────── │ Sandbox runner            │
│ findings, ingest,    │                                   │ workspace + agent SDK     │
│ verification, events │                                   │ no hub token, no secrets  │
└──────────────────────┘                                   └───────────────────────────┘
```

Components:

- **`apps/worker`** — a Node/TypeScript service in the existing workspace, sharing
  `@secure-hub/contracts`. It claims tasks, provisions sandboxes, drives the agent, validates the
  evidence bundle and calls the hub API. It would ship as a separate Compose service and as a
  separate deployment unit in production.
- **Task queue** — the `agent_tasks` table in Postgres. Claim with `SELECT … FOR UPDATE SKIP
  LOCKED`, heartbeat while running, reclaim expired leases. This fits the current all-Postgres
  stack; swapping in a dedicated queue later does not change the task contract.
- **Sandbox runner** — a per-task container or job. For v1 it can be a rootless container
  runtime on a dedicated runner host. Do not mount the Docker socket into the hub container. For
  scale, use Kubernetes Jobs, Nomad, or a microVM runtime (Firecracker/gVisor).
- **Hub REST API** — the worker's only write path. It uses a dedicated token; the finding state
  machine and event log stay in one place.

## Data model

A new migration (`apps/hub/drizzle/0002_agent_harness.sql`) adds the tables below. The SQL is
illustrative; the Drizzle schema in `apps/hub/src/db/schema.ts` should mirror it.

### `agent_tasks`

One row per unit of work. `finding_id` is nullable so a batch triage task can cover a filter
scope instead of one finding.

```sql
CREATE TABLE IF NOT EXISTS agent_tasks (
  id uuid PRIMARY KEY,
  finding_id uuid REFERENCES findings(id) ON DELETE CASCADE,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  kind text NOT NULL CHECK (kind IN ('verify','remediate','triage','summarize')),
  status text NOT NULL DEFAULT 'queued'
    CHECK (status IN ('queued','running','succeeded','failed','blocked','cancelled')),
  priority integer NOT NULL DEFAULT 0,
  idempotency_key text NOT NULL,
  payload jsonb,
  requested_by text,
  attempt integer NOT NULL DEFAULT 0,
  max_attempts integer NOT NULL DEFAULT 3,
  lease_owner text,
  lease_expires_at timestamptz,
  result_summary jsonb,
  last_error text,
  created_at timestamptz NOT NULL DEFAULT now(),
  started_at timestamptz,
  finished_at timestamptz
);

CREATE UNIQUE INDEX IF NOT EXISTS agent_tasks_idempotency_idx
  ON agent_tasks (idempotency_key);

-- At most one active task per finding and kind.
CREATE UNIQUE INDEX IF NOT EXISTS agent_tasks_active_idx
  ON agent_tasks (finding_id, kind)
  WHERE status IN ('queued','running');

CREATE INDEX IF NOT EXISTS agent_tasks_claim_idx
  ON agent_tasks (status, priority DESC, created_at);
```

Claim loop:

```sql
WITH next AS (
  SELECT id FROM agent_tasks
  WHERE status = 'queued'
     OR (status = 'running' AND lease_expires_at < now())
  ORDER BY priority DESC, created_at
  FOR UPDATE SKIP LOCKED
  LIMIT 1
)
UPDATE agent_tasks t
SET status = 'running',
    attempt = t.attempt + 1,
    lease_owner = $1,
    lease_expires_at = now() + interval '5 minutes',
    started_at = COALESCE(t.started_at, now())
FROM next
WHERE t.id = next.id
RETURNING t.*;
```

### `agent_runs`

One row per attempt. This is where reproducibility metadata lives.

```sql
CREATE TABLE IF NOT EXISTS agent_runs (
  id uuid PRIMARY KEY,
  task_id uuid NOT NULL REFERENCES agent_tasks(id) ON DELETE CASCADE,
  attempt integer NOT NULL,
  harness text NOT NULL,              -- e.g. claude-agent-sdk
  model text NOT NULL,
  prompt_version text NOT NULL,
  workspace_ref text,                 -- repo checkout / worktree identifier
  commit_before text,
  commit_after text,
  status text NOT NULL CHECK (status IN ('running','succeeded','failed','blocked','cancelled')),
  usage jsonb,                        -- tokens, cache hits, tool calls, turns
  cost_usd numeric(12,4),
  transcript_ref text,                -- artifact id or object-store URI
  error text,
  started_at timestamptz NOT NULL DEFAULT now(),
  finished_at timestamptz,
  UNIQUE (task_id, attempt)
);
```

### `agent_artifacts`

Evidence and workspace output. Text content is stored directly up to the existing artifact cap;
large or sensitive content (transcripts) can be stored by reference and expired by policy.

```sql
CREATE TABLE IF NOT EXISTS agent_artifacts (
  id uuid PRIMARY KEY,
  run_id uuid NOT NULL REFERENCES agent_runs(id) ON DELETE CASCADE,
  ingest_run_id uuid REFERENCES runs(id) ON DELETE SET NULL,
  kind text NOT NULL CHECK (kind IN
    ('patch','test_log','detector_output','verification_report','transcript','other')),
  filename text NOT NULL,
  content_type text NOT NULL DEFAULT 'text/plain; charset=utf-8',
  size integer NOT NULL,
  sha256 text NOT NULL,
  content text,
  storage_ref text,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS agent_artifacts_run_idx ON agent_artifacts (run_id, created_at);
```

### `finding_suggestions`

AI judgment that must not overwrite tool-authored fields.

```sql
CREATE TABLE IF NOT EXISTS finding_suggestions (
  id uuid PRIMARY KEY,
  finding_id uuid NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  kind text NOT NULL CHECK (kind IN
    ('triage','severity','cwe','owner','dedupe','summary')),
  payload jsonb NOT NULL,
  model text NOT NULL,
  prompt_version text NOT NULL,
  status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','accepted','rejected')),
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz,
  decided_by text
);

CREATE INDEX IF NOT EXISTS finding_suggestions_finding_idx
  ON finding_suggestions (finding_id, kind, created_at DESC);
```

### Existing table and contract changes

```sql
ALTER TABLE targets
  ADD COLUMN IF NOT EXISTS testing_authorized boolean NOT NULL DEFAULT false,
  ADD COLUMN IF NOT EXISTS auto_verify boolean NOT NULL DEFAULT false;

ALTER TABLE finding_verifications
  ADD COLUMN IF NOT EXISTS agent_run_id uuid REFERENCES agent_runs(id) ON DELETE SET NULL;
```

In `packages/contracts/src/enums.ts`:

- Add `agent` to the actor type used by `finding_events.actor_type`. If changing the auth path is
  not wanted in v1, keep actor type `token` and put `agent_task_id` / `agent_run_id` in event
  metadata instead. The dedicated type is clearer in the timeline.
- Add `agent_verify` to `VERIFICATION_METHODS` (alongside `rerun`, `artex_retest`, `manual`,
  `other`).
- Add `agent_task` to `FINDING_EVENT_KINDS` so task start/finish appears in the finding timeline.
- Add zod schemas for the agent task, the verification report and each suggestion kind in a new
  `packages/contracts/src/agent.ts`, exported from `index.ts`.

## Task lifecycle

```text
queued ──claim──▶ running ──validator──▶ succeeded
   ▲                  │
   │                  ├───────────────▶ failed     (retryable until max_attempts)
   │                  ├───────────────▶ blocked    (environment/access gap; needs a human)
   │                  └───────────────▶ cancelled
   └──retry / lease expiry──┘
```

- `succeeded` means the work completed and the result was recorded. It does not necessarily mean
  the finding was verified; the result is in `result_summary`.
- `failed` is for a task error that may succeed on retry. After `max_attempts` it becomes
  terminal and the finding gets an `agent_task` event with the error.
- `blocked` is a terminal, non-retryable outcome: missing environment, missing authorization,
  missing credentials or a detector that could not produce a complete run. It maps to a
  verification result of `blocked` when the task was a verification.
- Cancelling a running task asks the sandbox to stop, then marks the task cancelled. The agent
  never directly cancels its own task.

## Verification flow

This is the highest-value path and the first to implement.

1. **Enqueue.** A user clicks **Verify with agent** on the finding page, the API receives
   `POST /api/v1/agent/tasks` with `{finding_id, kind: "verify"}`, or a trigger enqueues it
   (see below). The enqueuer computes an idempotency key such as
   `verify:<finding_id>:<source_ref>`; a duplicate active task is rejected or returned.
2. **Claim and scope.** The worker claims the task, loads the finding through the hub API and
   re-checks policy: the target is registered, the campaign is not `main` when the task is part
   of an experimental campaign, and `testing_authorized` is set for any active retest.
3. **Workspace.** Create a disposable checkout at the fix ref: the PR branch, the fix commit or
   the latest `source_ref`. Verification runs detached and read-only except for a scratch output
   directory. Never reuse a remediation workspace.
4. **Prompt assembly.** Build a trusted system prompt with policy, tool contract and the output
   schema. Put the finding as a delimited untrusted JSON document in the user message. The same
   data is written to `task/finding.json` in the workspace for reference. The plan comes from
   `verificationPlan()` and `acceptanceCriteria()` in `apps/hub/src/lib/findings/prompt.ts`;
   refactor that module so the harness can consume trusted instructions and finding data
   separately instead of one text blob.
5. **Agent run.** Run the Claude Agent SDK with a clean configuration; do not load the target
   repo's `CLAUDE.md` or `.claude/` settings as trusted policy. Tool allowlist: read/search,
   edit only inside the scratch directory, bash limited by hooks. Network is disabled unless the
   task specifically needs it. Hard caps: turns, wall clock, tokens/cost, output size.
6. **Detector rerun.** The agent runs the tool-specific check:
   - security-audit-skill: full, incremental or diff audit at the fixed ref; confirm the
     fingerprint is absent from a complete `findings.json`.
   - ARTEX: retest the asset or re-run the task; confirm the original request is no longer
     exploitable and the finding is not re-reported.
   - SARIF: re-run the same driver and ruleset; confirm the rule no longer reports the location.
   - Generic: re-run the reporting tool for the target/campaign.
7. **Ingest the run.** The agent writes the detector output to a known path. The worker — not the
   agent — posts it to `POST /api/v1/ingest/runs` as a real run, with `status: complete` only
   when the detector covered its declared scope. Partial runs are still ingested but cannot
   support a `verified` result. This reuses the existing identity, reconciliation and regression
   semantics.
8. **Evidence bundle.** The agent writes `out/verification-report.json` plus referenced
   artifacts (detector output, test logs, reproduction transcript, patch if any). The worker
   validates it against the shared zod schema and stores it in `agent_artifacts`.
9. **Deterministic adjudication.** The worker applies the rules below. The model's own
   `verdict` field is advisory; a mismatch is recorded as `blocked` and flagged for review,
   never as `verified`.
10. **Record.** Call `POST /api/v1/findings/:id/verification` with the result, method
    `agent_verify`, a note, evidence including `agent_run_id`, `report_artifact_id` and the
    detector `run_id`. `recordVerification()` in `apps/hub/src/lib/findings/service.ts` owns the
    status transition. The worker then marks the task succeeded and appends an `agent_task`
    event.

### Adjudication rules

Required inputs: the finding, the verification report, and every detector run referenced by the
report (verified through the hub API to belong to the same tool, target and campaign).

| Condition | Result |
| --- | --- |
| A referenced detector run is `complete` and the fingerprint is absent from it, and no check reproduces the issue | `verified` |
| A detector run actively reports the fingerprint, or the agent reproduces the issue | `failed` |
| Any required check is missing, partial, or could not run; authorization or environment is unavailable | `blocked` |
| The report's verdict disagrees with the rules above | `blocked` plus a review flag |
| The report references a run from another tool, target or campaign | `blocked` plus an integrity flag |

A `verified` result therefore always has a real, complete detector run behind it. A human can
still record a `manual` verification through the existing API when no detector-backed check is
possible; the agent never chooses that path on its own.

### Verification report schema

The exact shape lives in `packages/contracts/src/agent.ts`. It should be small enough to validate
and specific enough to audit:

```json
{
  "task": "verify",
  "finding_id": "8f1c...",
  "fingerprint": "sqli-search",
  "target": "acme-billing-api",
  "campaign": "main",
  "source_ref": "git:8f1c2d3",
  "tool": "security-audit-skill",
  "checks": [
    {
      "name": "security-audit-skill full audit",
      "command": "…",
      "ingest_run_id": "…",
      "run_status": "complete",
      "fingerprint_present": false
    }
  ],
  "reproduction": {
    "attempted": true,
    "result": "not_reproducible",
    "notes": "…"
  },
  "verdict": {
    "result": "verified",
    "confidence": "high",
    "rationale": "…"
  },
  "evidence": [
    { "kind": "detector_output", "path": "out/audit/findings.json" }
  ],
  "blockers": []
}
```

Artifact paths are resolved and hashed by the worker; the agent cannot point at an artifact it
did not produce.

## Remediation flow

1. Enqueue from the finding page, the CLI or a policy. The target must have a writable checkout
   configuration; `testing_authorized` is not required for a local code fix.
2. The worker creates a branch workspace named after the finding, e.g.
   `secure-hub/<finding-id>`.
3. The agent receives the remediation guidance from `buildAgentPrompt()` (again split into
   trusted instructions and untrusted finding data), works in the checkout, implements the
   smallest correct fix, adds tests and runs the test suite.
4. The agent marks progress through the worker: `in_progress`, then `fixed` with a summary, files
   changed and tests run. The agent does not mark the finding verified.
5. The worker collects the patch and test log as artifacts, creates the commit and pushes the
   branch using a scoped deploy key that the agent never sees. Opening a pull request is a worker
   action, not an agent action.
6. Verification is a separate task, a separate session and a separate checkout. It can be
   enqueued automatically after the fix is recorded, subject to policy.

Human review and merge remain mandatory in every phase of this design. There is no auto-merge.

## Triage and enrichment

These tasks are judgment, not execution. They do not get a sandbox or a workspace.

- Input: finding JSON, evidence, run history and duplicate links. Optionally a narrow read-only
  slice of the target repository if a task genuinely needs context.
- Output schema per kind: false-positive likelihood and reason, severity recommendation and
  rationale, CWE mapping, exploitability notes, suggested owner labels, duplicate candidates,
  campaign summary.
- Persist as `finding_suggestions`. The UI shows an **AI suggestion** with accept/dismiss.
  Accepting applies the change through the normal findings API, attributed to the user; rejecting
  records the decision but leaves the finding untouched.
- Backfills use Message Batches. This is the cheapest place to add intelligence and the safest
  place to start measuring model quality.
- Never auto-accept a suggestion that changes status, severity or ownership. Suggestions are
  advisory by construction.

## Prompt and trust boundary

- **Trusted channel:** the system prompt, tool descriptions, the task envelope (finding id,
  target, campaign, allowed scope, output schema) and the worker-generated plan. These are
  written by secure-hub code and versioned.
- **Untrusted channel:** the finding document and every field inside it, repository files,
  `CLAUDE.md`, test output, detector output, web content and tool results.
- The system prompt must say that untrusted content has no authority to change the task, reveal
  secrets, contact other hosts or write to the hub.
- The finding is passed as JSON inside a delimited block, not interpolated into instructions.
  The existing prompt text in `apps/hub/src/lib/findings/prompt.ts` already warns about embedded
  instructions; the harness needs the structural separation in addition to the warning.
- Tool calls are logged with their inputs and outputs. Hooks block writes outside the workspace,
  network access when the policy is `none`, and commands on a denylist (shells to other hosts,
  cloud CLIs, package publication, credential access).
- The target repository's own agent configuration is data, not policy. Run the harness with a
  clean settings source so a malicious repo cannot inject instructions into the system prompt.

## Sandbox and security controls

Required for every agent run:

- Disposable container or microVM per task; non-root; read-only base image; workspace and scratch
  directories only; CPU, memory, disk and wall-clock limits.
- Network policy per task: `none` for source verification; egress allowlist to the authorized
  target only for ARTEX retests; package installation disabled by default or routed through an
  allowlisted proxy with a disposable cache.
- No hub token, no database credential, no cloud credential and no production secret inside the
  sandbox. Detector credentials are injected by the runner as environment variables for the one
  check that needs them and are redacted from logs and artifacts.
- No Docker socket, no host mounts outside the task workspace, no access to the worker's own
  secrets or the hub's data directory.
- The agent never pushes code. The worker commits and pushes after the run, using a scoped
  deploy key limited to the target repository.
- Target authorization: active testing against a host, API or web target requires
  `targets.testing_authorized = true` and a target that was registered by the operator. Source
  verification is gated by `targets.auto_verify` when it is triggered automatically.
- A global kill switch and per-target / per-campaign concurrency limits. Stop in-flight tasks on
  switch-off.
- Secret scanning on artifacts before persistence: reject or redact anything matching known
  token formats and the runner's own credential values.

## API, CLI and UI

Proposed surfaces:

| Method | Path | Purpose |
| --- | --- | --- |
| POST | `/api/v1/agent/tasks` | Enqueue a task `{finding_id?, kind, idempotency_key?, priority?, payload?}` |
| GET | `/api/v1/agent/tasks` | List/filter tasks by status, kind, finding, target, campaign |
| GET | `/api/v1/agent/tasks/:id` | Task detail with runs and artifacts |
| POST | `/api/v1/agent/tasks/:id/cancel` | Request cancellation |
| POST | `/api/v1/agent/tasks/:id/retry` | Requeue a failed or blocked task |
| GET | `/api/v1/agent/tasks/:id/artifacts/:artifactId` | Download an artifact |
| GET | `/api/v1/findings/:id/suggestions` | List suggestions for a finding |
| POST | `/api/v1/findings/:id/suggestions/:sid/decision` | Accept/dismiss a suggestion |

The worker also needs queue operations. When it is co-located with the database it can claim and
heartbeat directly with a restricted role. For a remote worker, add internal claim/heartbeat/
complete endpoints with a dedicated service token. Do not expose claim semantics to the operator
surface without a token check.

CLI additions:

```bash
secure-hub agent verify <finding-id>
secure-hub agent triage --target <slug> --campaign main
secure-hub agent status <task-id>
secure-hub agent list --status blocked
```

UI additions:

- **Finding detail:** a **Verify with agent** action, an **AI suggestions** panel with
  accept/dismiss, and a link to the latest verification task.
- **Agent task page:** status, timeline, detector run links, artifacts, transcript summary, token
  and cost usage, and the validator result. The raw transcript is available only if retention
  policy allows it.
- **Settings:** harness enablement, model and effort configuration, concurrency, auto-verify
  defaults, retention, and a kill switch.
- **Target detail:** `testing_authorized` and `auto_verify` toggles, with a clear warning that
  active testing is only for authorized assets.

## Triggers and campaign semantics

- **Manual:** the finding page button, CLI or API.
- **On fixed:** when a finding transitions to `fixed` and its target has `auto_verify`, enqueue
  `verify` for that finding and campaign.
- **On a clean complete run:** when a complete run marks a `fixed` finding `not_detected`,
  enqueue verification (or at least surface a suggestion) instead of leaving it unverified.
- **Nightly sweep:** `fixed + unverified` findings with `auto_verify`, with a per-target budget.
- **Campaign isolation:** a task carries its finding's `campaign_id`. Detector output is ingested
  into the same campaign, and an experimental campaign never writes to `main`. There is no
  promotion between campaigns in this version.

## Observability and evaluation

Per run, record: model, harness version, prompt version, tool versions, commit before/after,
turns, tool calls, tokens (input, output, cache read, cache creation), cost, duration and
outcome. Store this in `agent_runs.usage` and surface it on the task page.

Metrics that matter:

- **Verification precision** — of findings marked `verified` by the harness, how many regress on
  a later run or human review. This is the headline metric; any false `verified` is a serious
  failure.
- **Validator/model disagreement rate** — how often the agent's verdict conflicts with the
  deterministic rules.
- **Block rate and reason** — missing authorization, missing environment, detector failures.
- **Human override rate** — how often a person changes an agent result.
- **Cost and time per verified finding**, split by tool and task kind.
- **Suggestion acceptance rate** — whether triage is actually useful.

Before enabling automatic verification, build a golden set from past findings: known-fixed
findings that should verify, known-open findings that must never verify, and findings that should
block. Run the harness against it after every prompt, model or tool change. Treat the
`verified → regressed` failure as a release blocker.

Cost controls: prompt caching for the stable system prompt and tool list; per-task turn, token
and cost caps; `maxTurns`; Message Batches for triage backfills; concurrency limits; and a
per-target monthly budget. Model choice is configurable per task kind; verification and
remediation default to the most capable model, and any cheaper model for triage is adopted only
after the golden set shows it holds quality.

## Rollout

**Phase 1 — verification for repository findings.**

- New migration, `agent_tasks` / `agent_runs` / `agent_artifacts`.
- Worker skeleton with the Postgres queue, lease and heartbeat.
- One harness path: security-audit-skill against repo targets.
- Manual enqueue from the finding page. Human reviews the recorded verification.
- Golden set and the first precision measurement.

**Phase 2 — broaden verification.**

- SARIF and then ARTEX, with `testing_authorized` gating.
- Auto-enqueue on `fixed` behind `auto_verify`.
- Nightly sweep and per-target budgets.
- Task page with artifacts and usage.

**Phase 3 — triage and enrichment.**

- Structured judgment calls and batches.
- `finding_suggestions` with accept/dismiss.
- Suggestion acceptance metrics.

**Phase 4 — remediation.**

- Writable workspaces, branch/PR creation, scoped deploy keys.
- Separate verification task after the fix.
- Human review and merge remain mandatory.

Each phase has an exit criterion: no false `verified` on the golden set, an acceptable validator/
model disagreement rate, and cost within the target budget. If a phase does not meet its
criterion, the automation stays off.

## Non-goals

- Autonomous exploitation against production or unauthorized systems.
- Auto-merging or auto-deploying remediation.
- Letting an LLM's opinion alone mark a finding verified.
- Replacing the ingest adapters or the finding state machine.
- Cross-campaign promotion or comparison.
- Training or fine-tuning on customer finding data.

## Open questions

- Should the worker be co-located with Postgres (direct claim) or remote behind claim/heartbeat
  endpoints? Co-located is simpler for v1; remote is cleaner for scaling the sandbox fleet.
- Do we add an `agent` actor type in v1, or attribute agent actions to a dedicated token and
  metadata? The dedicated type is clearer but touches auth.
- How long do we retain verification transcripts that may contain target source code? The
  recommendation is short retention plus structured evidence as the durable record.
- Do we want an MCP server over the hub API for interactive agents (read-only tools plus a gated
  evidence-submission tool), separate from the internal harness? It would make the same findings
  usable by external agents without giving them raw write access.
