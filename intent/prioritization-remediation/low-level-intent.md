# Low-Level Intent: Execution Plan for Decision-First Prioritization and Remediation

Parent intent: [`high-level-intent.md`](./high-level-intent.md)  
Companions: [Universal vulnerability model](../../docs/universal-vulnerability-model.md),
[Prioritization and remediation proposal](../../docs/prioritization-remediation-proposal.md),
[Traceability](./traceability.md)  
Date: 2027-01-01  
Status: Proposed execution design — do not implement until high-level intent is approved.

This document translates the approved vision into concrete contracts, migrations, services, APIs,
CLI commands, UI, tests, acceptance criteria, and an agent execution protocol. An executing agent
must work one phase at a time and stop at each review gate.

## 1. Invariants and compatibility rules

- All database changes are additive migrations in `apps/hub/drizzle/`; no destructive changes to
  existing tables or data. Existing findings, runs, occurrences, events, links, targets, tokens,
  and URLs keep working.
- Existing ingest envelope fields and all five adapters continue to work. New envelope fields are
  optional. Existing API paths and CLI commands remain valid.
- The per-tool `findings` row and its identity hash remain the provenance/assertion record. The
  vulnerability layer is additive; no finding identity is recomputed by this program.
- Source facts are never overwritten by derived conclusions. Decision packets and factors are
  derived, versioned, and carry source/as-of metadata.
- Unknown is preserved distinctly: `unscored` severity and `unknown` factor buckets are not mapped
  to `info` or `low`. Missing data lowers confidence and is listed in the rationale.
- No network access in tests. Intel sync is an explicit script and supports local fixture files.
- Never copy secret values into canonical fields, decision factors, packets, or logs.
- Policy evaluation is pure, deterministic, and versioned. Identical inputs + policy version +
  factor inputs produce identical packets (no clocks in ranking except `computed_at`, `due_at`
  derived from computed_at + SLA).
- Existing behavior remains default-compatible where possible. New UI/queue behavior is controlled
  by explicit views/routes; migration backfill leaves legacy data intact.

Verification commands used throughout (run from repository root):

```bash
npm run typecheck
npm test
# integration requires Postgres (docker compose up -d db); default TEST_DATABASE_URL:
# postgresql://securehub:securehub@localhost:5432/securehub_test
npm run test:integration
npm run build
npm run build -w @secure-hub/cli
```

E2E (only when hub and demo seed are running; per `README.md`):

```bash
npm run test:e2e
```

## 2. Current baseline (files to understand before editing)

- Contracts: `packages/contracts/src/{schemas.ts,enums.ts,identity.ts,linking.ts,index.ts}` and
  `packages/contracts/src/adapters/*`.
- DB schema/migrations: `apps/hub/src/db/schema.ts`, `apps/hub/drizzle/0000_init.sql`,
  `0001_run_artifacts.sql`, runner `apps/hub/scripts/migrate.mjs`.
- Ingest: `apps/hub/src/lib/ingest/service.ts` (`ingestEnvelope`, `suggestLinks`),
  `apps/hub/src/lib/ingest/upload.ts`.
- Findings: `apps/hub/src/lib/findings/{service.ts,filters.ts,prompt.ts}`.
- Catalog: `apps/hub/src/lib/catalog/service.ts`.
- API: `apps/hub/src/app/api/v1/**`; UI: `apps/hub/src/app/(main)/**`,
  `apps/hub/src/components/**`.
- CLI: `packages/cli/src/commands/{findings.ts,ingest.ts,catalog.ts}`, `client.ts`, `index.ts`.
- Tests: `packages/contracts/test/*`, `packages/cli/test/*`,
  `apps/hub/test/integration/ingest.test.ts` (resets schema by applying all migrations).

Current facts that shape the plan:

- `SEVERITIES` is `["critical","high","medium","low","info"]`; DB has inline check
  `findings_severity_check`; `normalizeSeverity` maps unknown/missing to `info`.
- Findings have per-tool unique identity `(target_id, campaign_id, identity_hash)`; links are
  `finding_links` with states `suggested|accepted|dismissed`.
- Runs have `status` `complete|partial|failed` and freeform `scope`; no coverage table.
- `finding_verifications` already has nullable `run_id` unused by `VerificationCreateSchema`.
- `app_settings` exists (`key`, `value jsonb`, `updated_at`); ideal for policy storage.
- No background worker/queue exists; scheduled work is scripts (`npm run ...`) and request-time
  services.

## 3. Target architecture and module map

```
packages/contracts/
  enums.ts              new enums: unscored, lanes, context, fix, coverage, remediation, feedback
  schemas.ts            canonical finding additions, target context, run coverage, verify fields
  decisions.ts          factor facts, policy schema/default, pure evaluatePolicy(), points, rationale
  coverage.ts           subject keys, normalize, coversSubject(), finding subject refs, inferred coverage
  vulnerabilities.ts    pure aggregation: severity/confidence/lifecycle/advisory/fix/time sensitivity
  weakness.ts           CWE normalization, secret/time-sensitivity classification, advisory extraction
  index.ts              exports

apps/hub/
  drizzle/0002_decision_foundation.sql
  drizzle/0003_intel.sql
  drizzle/0004_consolidation_coverage.sql
  drizzle/0005_context_remediation.sql
  drizzle/0006_feedback_trust_clusters.sql
  src/db/schema.ts      mirror every migration table/column
  src/lib/decisions/
    factors.ts          build DecisionFactor inputs from vulnerability/members/target/intel/context/trust
    policy.ts           read/validate/store policy in app_settings; version bump; default fallback
    packets.ts          compute packet, upsert cache, append history on change, triggers
    service.ts          queue query, vulnerability detail read model, policy evaluation helpers
    evaluate.ts         offline replay: dataset + candidate policy -> lane/rank changes/outcomes
  src/lib/vulnerabilities/service.ts   resolve/create, merge, split, aliases, events, refresh packets
  src/lib/intel/{service.ts,sources.ts} KEV/EPSS/OSV sync, lookup, as-of metadata, affected recompute
  src/lib/coverage/service.ts          store/infer run coverage, matching queries, coverage status
  src/lib/context/service.ts           vulnerability context get/put/import with audit
  src/lib/remediation/{fix.ts,plans.ts,clusters.ts} fix derivation, plans, clusters
  src/lib/feedback/service.ts          record outcomes, backfill from events/verifications/links
  src/lib/trust/service.ts             detector trust stats from feedback
  src/lib/metrics/service.ts           program metrics + baseline report
  scripts/{rebuild-decisions.ts,sync-intel.ts,sweep-acceptance.ts,evaluate-policy.ts,
           backfill-feedback.ts,report-metrics.ts}
  test/integration/*.test.ts           new integration suites
  test/unit/*.test.ts                  hub pure-function tests (new pattern; vitest excludes integration)

apps/hub/src/app/api/v1/
  queue/route.ts
  vulnerabilities/[id]/{route.ts,merge/route.ts,split/route.ts,context/route.ts,
                        remediation-plans/route.ts}
  remediation-plans/[id]/route.ts
  policy/route.ts
  metrics/route.ts
  clusters/{route.ts,[id]/route.ts,[id]/vulnerabilities/route.ts}
  runs/[id]/route.ts (include coverage)
  ingest/runs/route.ts (already exists; schema adds coverage)
  findings/[id]/route.ts (include vulnerability + decision summary)

apps/hub/src/app/(main)/:
  findings/page.tsx (priority queue view + all findings view)
  vulnerabilities/[id]/page.tsx
  metrics/page.tsx
  targets/[slug]/page.tsx & target form (context fields)
  runs/[id]/page.tsx (coverage)
  settings/page.tsx (policy editor + intel status)
  components: priority-queue-table, decision-panel, vulnerability-actions, context-form,
              remediation-plan-card, cluster-panel, policy-editor

packages/cli/src/commands/
  queue.ts, vulnerabilities.ts, context.ts, plans.ts, metrics.ts, policy.ts
  findings.ts (verify flags, show includes decision)
  catalog.ts (target fields)
```

## 4. Shared contracts specification

### 4.1 Enums (`packages/contracts/src/enums.ts`)

- `SEVERITIES = ["critical","high","medium","low","info","unscored"]`. Add `unscored` to
  `SEVERITY_RANK` as `0` (below info=1). `normalizeSeverity(value)`:
  - explicit variants `informational`/`info` -> `info`
  - known severity -> itself
  - missing/blank/unknown/`UNKNOWN`/`unrated` -> `unscored`
  - `isSeverity` includes unscored.
  Update all switch/maps and UI severity badges/stat types for the sixth value.
- `PRIORITY_LANES = ["act_now","fix_now","verify","validate","plan","monitor","accept"]`.
  `LANE_ORDER` is index order.
- `TARGET_CRITICALITIES = ["critical","high","medium","low","unknown"]`.
- `TARGET_ENVIRONMENTS = ["prod","staging","dev","test","unknown"]`.
- `EXPOSURE_LEVELS = ["internet","authenticated","internal","privileged","unknown"]`.
- `REACHABILITY_STATES = ["reachable","unreachable","unknown"]`.
- `DEPENDENCY_SCOPES = ["runtime","dev","test","unknown"]`.
- `FIX_STATES = ["fixed_available","patch_available","no_fix_known","unknown"]`.
- `LIFECYCLE_BUCKETS = ["active","verify","done","accepted"]`.
- `COVERAGE_SUBJECT_KINDS = ["file","package","url","asset","host","endpoint","repository","other"]`.
- `COVERAGE_MATCH_MODES = ["exact","prefix"]`.
- `COVERAGE_SOURCES = ["declared","inferred","unknown"]`.
- `CONTEXT_METHODS = ["manual","import","lockfile","call_graph","runtime_agent","tool","other"]`.
- `CONTEXT_CONFIDENCES = ["high","medium","low","unknown"]`.
- `REMEDIATION_ACTIONS = ["upgrade_dependency","patch_code","change_config","rotate_secret",
  "compensating_control","investigate","other"]`.
- `REMEDIATION_STATUSES = ["proposed","accepted","in_progress","completed","rejected"]`.
- `EFFORT_ESTIMATES = ["trivial","small","medium","large","unknown"]`.
- `BREAKING_RISKS = ["low","medium","high","unknown"]`.
- `FEEDBACK_KINDS = ["triage_status","false_positive","risk_accepted","duplicate","merge","split",
  "verification_verified","verification_failed","verification_blocked","reopen","regression",
  "acceptance_expired","link_dismissed","plan_status"]`.

### 4.2 Canonical and API schemas (`packages/contracts/src/schemas.ts`)

Extend `CanonicalFindingSchema` (all optional except severity default change):

- `severity` default becomes `"unscored"` (adapters must pass explicit normalized values; explicit
  informational still `info`).
- `advisory_ids: z.array(z.string().max(100)).max(100).optional()` — normalized CVE/GHSA/OSV IDs.
- `rule_id: z.string().max(300).optional()` — detector rule/policy/vulnerability identifier.
- `fix: FixSchema.optional()` where
  `FixSchema = { available?: boolean; versions?: string[] (max 50); package?: string; ecosystem?: string;
  purl?: string; notes?: string }`.
- `IdentityInput`/ingest stores `identity_version` constant `1`; export `IDENTITY_VERSION = 1` from
  `identity.ts`; add optional `identity_version`? Not in envelope; server writes current constant.

Extend target schemas (`IngestTargetSchema`, `TargetCreateSchema`, `TargetUpdateSchema`):

- `criticality: TargetCriticality.optional()`, `owner: string max 300 optional`,
  `environment: TargetEnvironment.optional()`. Create defaults: criticality `unknown`, environment
  `unknown`. Update accepts nullable/optional for owner. Envelope target on create persists fields
  (on existing target, envelope must not overwrite context unless field provided? rule: only apply
  provided non-undefined fields on create; for existing target, do not overwrite owner/criticality
  from ingest unless target was created by that ingest; context is operator-owned. Document and
  test.)

Extend run schema (`IngestRunSchema`):

- `coverage: RunCoverageSchema.optional()`:
  ```ts
  RunCoverageSchema = z.object({
    subjects: z.array(z.object({
      kind: CoverageSubjectKind,
      key: z.string().min(1).max(4000),
      match: z.enum(COVERAGE_MATCH_MODES).default("exact"),
      label: z.string().max(1000).optional(),
    })).max(5000).default([]),
    rules: z.array(z.string().max(500)).max(5000).optional(),
    source: z.enum(["declared","inferred"]).optional(), // server sets; callers may omit
    notes: z.string().max(4000).optional(),
  })
  ```

Extend `VerificationCreateSchema`:

- `run_id: z.string().uuid().optional()`
- `force: z.boolean().optional()` (override coverage gate; requires `reason`)
- `reason: z.string().max(4000).optional()`
- refine: if `force === true`, `reason` required (non-empty).

Add schemas (in new files and exported from `index.ts`):

- `VulnerabilityContextSchema` (exposure, environment?, reachability?, dependency_scope?, method,
  source, confidence, coverage?, note optional). Require at least one of exposure/environment/
  reachability/dependency_scope/note.
- `RemediationPlanCreateSchema` / `RemediationPlanUpdateSchema` with action_type, summary, action
  jsonb object, validation optional object, rollback optional object, estimated_effort default
  unknown, breaking_risk default unknown, owner optional, actual_effort_minutes optional int >= 0
  (update only), status update.
- `MergeVulnerabilitySchema` `{ other_vulnerability_id: uuid, note?: string }`.
- `SplitVulnerabilitySchema` `{ finding_ids: uuid[] min1, note?: string }`.
- `ClusterCreateSchema` / `ClusterUpdateSchema` / `ClusterMembersSchema`.
- `QueueQuerySchema` filters: campaign default main, target, label[], lane[], owner, criticality,
  environment, include_accept default false, page default1, page_size max200.

### 4.3 Decision policy and factors (`packages/contracts/src/decisions.ts`)

Factor keys and buckets (exact keys stored in packet `factors`):

| Factor key | Buckets | Source rule |
| --- | --- | --- |
| `severity` | critical, high, medium, low, info, unscored | max across member findings |
| `confidence` | high, medium, low, unknown | best member confidence, capped by detector trust |
| `exploitability.kev` | yes, no, unknown | KEV feed for CVE advisory; `no` only when CVE advisory + successful KEV sync exists |
| `exploitability.epss` | high, medium, low, unknown | max EPSS across member CVEs; thresholds high>=0.5, medium>=0.1 |
| `exposure` | internet, authenticated, internal, privileged, unknown | vulnerability context; default unknown |
| `reachability` | reachable, unreachable, unknown | vulnerability context; default unknown |
| `environment` | prod, staging, dev, test, unknown | target.environment then label fallback |
| `criticality` | critical, high, medium, low, unknown | target.criticality then label fallback |
| `fix` | fixed_available, patch_available, no_fix_known, unknown | derived fix metadata/remediation |
| `lifecycle` | active, verify, done, accepted | aggregated member state (section 4.4) |
| `time_sensitivity` | secret, none | any member category/CWE is a secret exposure |
| `detector_trust` | trusted, neutral, poor, unknown | feedback stats per tool+rule (phase 4; unknown before) |

`FactorFactSchema` (stored for each key):

```ts
{
  bucket: z.string(),
  value: z.unknown().optional(),      // raw numeric/boolean/label for display
  known: z.boolean(),
  source: z.string(),                 // e.g. "target.criticality", "intel.kev", "context.reachability"
  as_of: z.string().optional(),       // ISO date/time for intel/context/trust
  confidence: z.enum(CONTEXT_CONFIDENCES).default("unknown"),
  detail: z.string().optional()       // e.g. "CVE-2024-1234; EPSS 0.91; KEV added 2024-03-01"
}
```

`DecisionPacketSchema`:

```ts
{
  vulnerability_id: uuid,
  policy_id: string,
  policy_version: int,
  lane: PriorityLane,
  rank_score: number,
  matched_rule: string,
  factors: Record<FactorKey, FactorFact>,
  lifecycle: LifecycleBucket,
  confidence: ContextConfidence,       // packet confidence rule below
  owner: string | null,
  due_at: string | null,
  recommended_action: { type: string, summary: string, details?: Record<string, unknown> },
  explanation: string[],
  computed_at: string
}
```

`DecisionPolicySchema` (recursive condition with `z.lazy`):

```ts
{
  id: "default",
  version: int >= 1,
  lanes: [{ id: PriorityLane, label: string, sla_hours: int|null }], // canonical order
  buckets: { epss_high: 0.5, epss_medium: 0.1 },
  points: Record<FactorKey, Record<bucket, number>>,
  rules: [{ id: string, lane: PriorityLane, when: Condition }],
}
Condition = { always: true }
  | { factor: FactorKey, in: string[] }
  | { all: Condition[] } | { any: Condition[] } | { not: Condition }
```

`evaluatePolicy(buckets, policy)` is a pure exported function returning
`{ lane, matched_rule, rank_score, points_breakdown, explanation }`. It evaluates rules in order
(first match wins), sums `points[factor][bucket]` for all 12 factors, and builds explanation lines:
- `"Lane <lane>: matched rule <id> (...relevant conditions)"`
- `"Priority points <score>: severity high +70; KEV yes +80; ..."`
- `"Unknown factors: reachability, ... (not treated as low)"`

Default policy (`DEFAULT_DECISION_POLICY`, `id: "default"`, `version: 1`):

SLA hours: `act_now` 24, `fix_now` 336, `verify` 168, `validate` 72, `plan` 720, `monitor` null,
`accept` null.

Points (unspecified bucket = 0):
- severity: critical 100, high 70, medium 40, low 15, info 5, unscored 0
- exploitability.kev: yes 80
- exploitability.epss: high 40, medium 20, low 5
- exposure: internet 50, authenticated 30, internal 15, privileged 10
- reachability: reachable 40, unreachable -20
- criticality: critical 40, high 25, medium 10
- environment: prod 10, staging 5
- fix: fixed_available 10, patch_available 5
- confidence: high 10, medium 5, low -10
- time_sensitivity: secret 30
- detector_trust: trusted 10, poor -20

Rules in order:

1. `done` -> `accept`: `{factor:"lifecycle", in:["done"]}`
2. `accepted` -> `accept`: `{factor:"lifecycle", in:["accepted"]}`
3. `act-kev-exposed` -> `act_now`:
   `all: [{factor:"exploitability.kev", in:["yes"]}, {any: [{exposure in internet,authenticated}, {criticality in critical,high}, {reachability in reachable}]}]`
4. `act-secret-prod` -> `act_now`:
   `all: [{time_sensitivity in secret}, {environment in prod}]`
5. `validate-low-confidence` -> `validate`:
   `any: [{confidence in low,unknown}, {severity in unscored}, {detector_trust in poor}]`
6. `verify-ready` -> `verify`: `{factor:"lifecycle", in:["verify"]}`
7. `fix-exposed-important` -> `fix_now`:
   `all: [{severity in critical,high}, {any: [{exposure in internet,authenticated}, {reachability in reachable}, {criticality in critical,high}, {exploitability.kev in yes}, {environment in prod}]}]`
8. `plan-important` -> `plan`:
   `any: [{severity in critical,high}, {all: [{severity in medium}, {any: [{exposure in internet,authenticated}, {reachability in reachable}, {criticality in critical,high}]}]}]`
9. `monitor-default` -> `monitor`: `{always:true}`

Tie-breakers for queue ordering (SQL): lane order, `rank_score desc`, `due_at asc nulls last`,
vulnerability first-seen (earliest first), `vulnerability_id asc`.

### 4.4 Aggregation and derivation rules (`packages/contracts/src/vulnerabilities.ts`)

Pure exported helpers:

- `memberIsSecret(finding)`: category/title normalized matches secret/credential/private key
  patterns OR cwe contains `CWE-798`/`CWE-312`; ensure Trivy secret fixture maps true.
- `aggregateSeverity(members)`: max rank; if every member severity unscored -> unscored.
- `aggregateConfidence(members)`: max of normalized `confidence` strings (`high|medium|low|unknown`);
  source verdict can inform only via adapter-provided confidence.
- `aggregateAdvisoryIds(members)`: union of `advisory_ids` normalized uppercase plus extraction from
  `evidence` keys `vulnerability_id`, `cve`, `cve_ids`, `cwe_ids`? Only advisory-like values;
  helper `extractAdvisoryIds` in `weakness.ts` checks canonical field first, then evidence keys.
- `deriveFixState(members)`: fixed_available if any member `fix.versions?.length` or evidence
  `fixed_version`/`patched_versions`; patch_available if any remediation.strategy/code_changes or
  `fix.available === true`; no_fix_known only if explicit `fix.available === false` or Trivy status
  `will_not_fix`/`end_of_life`; else unknown. (Also return structured `FixMetadata` for plans.)
- `aggregateLifecycle(members)`:
  - member is `done` if status in `false_positive|duplicate|ignored` OR verificationStatus
    `verified` OR (status in `fixed|resolved` AND verification verified).
  - member is `accepted` if status `risk_accepted` with unexpired acceptance.
  - member is `verify` if status in `fixed|resolved` (not verified) OR (status in
    `open|confirmed|in_progress` AND detectionState `not_detected`).
  - member is `active` if status in `open|confirmed|in_progress` AND detectionState `detected`.
  - vulnerability: if all members done -> `done`; else if all members accepted/done and at least
    one accepted -> `accepted`; else if any active -> `active`; else if any verify -> `verify`;
    else `done`.
- Package confidence: max(member confidence) capped to `low` if detector_trust poor or severity
  unscored; capped to `medium` if any of exposure/reachability/criticality is unknown; otherwise
  source confidence (unknown propagates as unknown when source confidence unknown).

### 4.5 Coverage helpers (`packages/contracts/src/coverage.ts`)

- `normalizeCoverageSubject(kind, key)`: files via `normalizePath`; urls via `normalizeUrlKey`;
  packages lowercased + trimmed (prefer purl); assets/hosts lowercased; repository normalized path.
- `findingSubjectRefs(finding)`: returns normalized subject refs for the finding/vulnerability:
  - location.file -> `{kind:"file", key, match:"prefix"}` plus package ref from evidence
    `purl`/`pkg_name` when present (`package` exact);
  - location.url or url asset -> `{kind:"url", key, match:"prefix"}`;
  - location.asset / assets host/domain/ip -> `{kind:"asset"|"host", key, match:"exact"}`;
  - container artifact -> repository/other exact from asset if no file/package.
- `coversSubject(coverageSubjects, subjectRef)`: exact matches normalized equality; prefix matches
  when coverage key is prefix of subject key on path/URL segment boundary (avoid `src/a` matching
  `src/ab`).
- `runCoversRefs(coverageSubjects, refs)`: all active vulnerability subject refs covered (a ref is
  covered if any coverage subject matches it with compatible kind/prefix). Missing/unknown
  coverage returns false with reason `coverage_unknown`.
- `inferCoverageFromRun(envelope/run)`: if `run.coverage` declared, use it (`source: declared`);
  else if `run.scope` is non-empty and tool is source-based (`security-audit-skill`,
  `sarif:*`), emit file/prefix subjects with `source: inferred` (only for scope entries that look
  like paths, not URLs; do not infer for Trivy/Aikido/ARTEX without explicit metadata); else no
  subjects -> unknown. Document this inference exactly in `docs/ingestion.md`.

## 5. Data model and migrations

Mirror every change in `apps/hub/src/db/schema.ts`; use `IF NOT EXISTS` where possible; backfills
must be safe on existing data.

### 5.1 `0002_decision_foundation.sql` (Phase 0)

- Update severity check: drop `findings_severity_check` if exists; add check including `unscored`.
- `findings` add columns:
  - `advisory_ids text[] NOT NULL DEFAULT '{}'`
  - `rule_id text`
  - `fix jsonb`
  - `identity_version integer NOT NULL DEFAULT 1`
  - `vulnerability_id uuid` (FK added after backfill)
- `targets` add columns:
  - `criticality text NOT NULL DEFAULT 'unknown' CHECK (...)`
  - `owner text`
  - `environment text NOT NULL DEFAULT 'unknown' CHECK (...)`
- Create `vulnerabilities`:
  - `id uuid PRIMARY KEY`, `target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE`,
    `campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT`,
    `identity_hash text NOT NULL`, `identity_version integer NOT NULL DEFAULT 1`,
    `title text NOT NULL`, `summary text`, `primary_cwe text`, `cwe text[] NOT NULL DEFAULT '{}'`,
    `location jsonb`, `subject_key text`,
    `created_at timestamptz NOT NULL DEFAULT now()`, `updated_at timestamptz NOT NULL DEFAULT now()`,
    `UNIQUE (target_id, campaign_id, identity_hash)`, indexes `(target_id,campaign_id)`,
    `(primary_cwe)`.
- Backfill: insert one vulnerability per existing finding (`gen_random_uuid()` available on PG17),
  then set `findings.vulnerability_id`; add FK constraint and `NOT NULL` on
  `findings.vulnerability_id`; index `findings(vulnerability_id)`.
- Create `decision_packets`:
  - `vulnerability_id uuid PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE`,
    `policy_id text NOT NULL`, `policy_version integer NOT NULL`,
    `lane text NOT NULL CHECK (...)`, `rank_score double precision NOT NULL DEFAULT 0`,
    `matched_rule text NOT NULL`, `factors jsonb NOT NULL`, `lifecycle text NOT NULL`,
    `confidence text NOT NULL`, `owner text`, `due_at timestamptz`,
    `recommended_action jsonb NOT NULL`, `explanation jsonb NOT NULL DEFAULT '[]'::jsonb`,
    `computed_at timestamptz NOT NULL DEFAULT now()`.
  - indexes: `(lane, rank_score DESC)`, `(owner)`, `(due_at)`.

### 5.2 `0003_intel.sql` (Phase 1)

- `intel_indicators`: `identifier_type text NOT NULL` (`cve|ghsa|osv|other`),
  `identifier text NOT NULL`, `source text NOT NULL` (`kev|epss|osv|nvd|other`),
  `data jsonb NOT NULL`, `as_of_date date`, `fetched_at timestamptz NOT NULL DEFAULT now()`,
  `PRIMARY KEY (identifier_type, identifier, source)`, index `(identifier)`.
- `intel_syncs`: `source text PRIMARY KEY`, `last_success_at timestamptz NOT NULL`,
  `as_of_date date`, `record_count integer NOT NULL DEFAULT 0`, `last_error text`,
  `updated_at timestamptz NOT NULL DEFAULT now()`.

### 5.3 `0004_consolidation_coverage.sql` (Phase 2)

- `vulnerabilities` add `merged_into_id uuid REFERENCES vulnerabilities(id) ON DELETE SET NULL`,
  index. Merged rows are excluded from active queue and redirect reads/aliases to canonical root.
- `vulnerability_aliases`: `id uuid PRIMARY KEY`, `vulnerability_id uuid NOT NULL REFERENCES
  vulnerabilities(id) ON DELETE CASCADE`, `target_id`, `campaign_id`, `tool text NOT NULL`,
  `alias_key text NOT NULL` (normalized source fingerprint else identity hash),
  `created_at timestamptz`, `UNIQUE (target_id, campaign_id, tool, alias_key)`.
- `vulnerability_events`: like `finding_events` with `vulnerability_id`, `kind text NOT NULL`
  (`created`, `merge`, `split`, `alias`, `context`, `acceptance_expired`, `cluster`, `policy`),
  actor fields, `note`, `metadata jsonb`, `created_at`; index `(vulnerability_id, created_at DESC)`.
- `run_coverage`: `run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE`,
  `subject_kind text NOT NULL CHECK (...)`, `subject_key text NOT NULL`,
  `match_mode text NOT NULL DEFAULT 'exact' CHECK ('exact','prefix')`,
  `source text NOT NULL DEFAULT 'declared' CHECK ('declared','inferred','unknown')`,
  `label text`, `metadata jsonb`, `created_at timestamptz`,
  `PRIMARY KEY (run_id, subject_kind, subject_key, match_mode)`,
  index `(subject_kind, subject_key)`.
- `runs` add `coverage jsonb` (raw declared/inferred document for display/provenance).
- `finding_verifications` add `coverage_ok boolean`, `force boolean NOT NULL DEFAULT false`,
  `reason text`.

### 5.4 `0005_context_remediation.sql` (Phase 3)

- `vulnerability_context`: `vulnerability_id uuid PRIMARY KEY REFERENCES vulnerabilities(id) ON
  DELETE CASCADE`, `exposure text NOT NULL DEFAULT 'unknown' CHECK (...)`,
  `environment text CHECK (...) NULL`, `reachability text NOT NULL DEFAULT 'unknown' CHECK (...)`,
  `dependency_scope text NOT NULL DEFAULT 'unknown' CHECK (...)`,
  `method text NOT NULL`, `source text NOT NULL`, `confidence text NOT NULL`,
  `coverage jsonb`, `note text`, `updated_by_type/id/label`, `updated_at timestamptz NOT NULL
  DEFAULT now()`.
- `remediation_plans`: fields per section 4.2; `id uuid pk`, `vulnerability_id`, `finding_id
  nullable`, `target_id`, `action_type`, `status`, `summary`, `action jsonb`, `validation jsonb`,
  `rollback jsonb`, `estimated_effort`, `breaking_risk`, `owner`, `actual_effort_minutes integer`,
  `created_by_*`, `created_at`, `updated_at`; index `(vulnerability_id)`, `(status)`.

### 5.5 `0006_feedback_trust_clusters.sql` (Phase 4)

- `feedback_events`: `id uuid pk`, `vulnerability_id uuid REFERENCES vulnerabilities(id) ON DELETE
  SET NULL`, `finding_id uuid REFERENCES findings(id) ON DELETE SET NULL`, `kind text NOT NULL`
  (`FEEDBACK_KINDS`), actor fields, `payload jsonb NOT NULL DEFAULT '{}'`, `created_at`;
  indexes `(vulnerability_id, created_at DESC)`, `(finding_id)`, `(kind, created_at)`.
- `decision_packet_history`: `id uuid pk`, `vulnerability_id`, `policy_id`, `policy_version`,
  `lane`, `rank_score`, `factors jsonb`, `lifecycle`, `confidence`, `computed_at`; index
  `(vulnerability_id, computed_at DESC)`, `(policy_version, computed_at)`.
- `root_cause_clusters`: `id uuid pk`, `target_id`, `campaign_id`, `title text NOT NULL`,
  `weakness_cwe text`, `owner text`, actor fields, `created_at`, `updated_at`.
- `root_cause_cluster_vulnerabilities`: `cluster_id`, `vulnerability_id`, `added_at`,
  `PRIMARY KEY (cluster_id, vulnerability_id)`.
- `findings` add `risk_accepted_until timestamptz`, `risk_accepted_reason text`,
  `risk_accepted_by text`.

## 6. Service behavior

### 6.1 Vulnerability resolution and merge/split

`apps/hub/src/lib/vulnerabilities/service.ts`:

- `resolveVulnerabilityForFinding(tx, {target, campaign, tool, identityHash, sourceFingerprint,
  finding fields})`:
  1. If existing finding already has `vulnerability_id`, return it (updates do not create).
  2. Look up alias `(target,campaign,tool,aliasKey)` where aliasKey = normalized
     `source_fingerprint ?? source_id ?? identityHash`; if found -> canonical root via
     `merged_into_id`; attach finding.
  3. Else create vulnerability 1:1 with identity hash, copy title/summary/location/cwe, compute
     `subject_key` from coverage/findingSubjectRefs primary ref; create alias; emit
     `vulnerability_events(created)`.
  4. `subject_key` is derived deterministically (primary subject normalized); store so coverage
     checks are queryable without parsing JSON.
- `mergeVulnerabilities(actor, canonicalId, otherId, note)`:
  - Validate same target+campaign, both not merged elsewhere, no cycle/self; canonical root chosen
    by caller (the target vulnerability of the request); update canonical:
    merge `cwe`, title unchanged, `subject_key` retained; move all findings with
    `vulnerability_id = other` to canonical; update aliases of `other` to canonical; point
    `other.merged_into_id = canonical`; emit `merge` events on both; recompute packets for
    canonical; no physical delete.
  - Duplicate link acceptance calls this (using either vulnerability as canonical: preference:
    older vulnerability `created_at`, deterministic tie by id; record note/link id).
  - `resolveRootVulnerability(id)` follows `merged_into_id` chain with cycle guard.
- `splitVulnerability(actor, vulnerabilityId, findingIds, note)`:
  - Validate findings belong to root vulnerability and at least one finding would remain in
    original? Rule: split moves selected findings into a new vulnerability; if all findings are
    selected, create new vulnerability and leave original with no findings? Simpler reject if
    selected includes all current findings (must keep at least one in original) unless splitting
    a merged duplicate? Provide error `cannot_split_all_findings`; UI/CLI should select subset.
  - Create new vulnerability copying metadata from selected primary finding, identity_hash =
    hash of `split:<sourceVulnerabilityId>:<sorted finding ids>` with identity_version; move
    selected findings; create/adjust alias for each moved finding's tool+alias_key to new
    vulnerability; emit `split` events on both; recompute both packets.
- Existing `decideLink` accept path: call merge service inside same transaction; link remains
  accepted. Dismiss records `link_dismissed` feedback (phase 4) and no merge.
- Ingest service changes: use vulnerability service inside transaction; write new canonical
  columns (`advisory_ids`, `rule_id`, `fix`, `identity_version`, `vulnerability_id`); after
  loop recompute packets for touched vulnerabilities (or mark dirty); no packet recompute inside
  phase 0; in phase 1 call packets service once per touched vulnerability.

### 6.2 Coverage and verification

`apps/hub/src/lib/coverage/service.ts`:

- `storeRunCoverage(tx, runId, declaredCoverage, inferred)` -> rows in `run_coverage`, raw doc in
  `runs.coverage`.
- `coverageStatus(vulnerability, runId?)`: summarize `covered|partial|uncovered|unknown` based on
  vulnerability subject refs and a run's coverage (or across latest complete runs for display);
  return matched/missing refs and source (`declared|inferred|unknown`).
- `runCoversVulnerability(runId, vulnerabilityId)`: boolean + reasons; uses root vulnerability
  active member findings' refs (`findingSubjectRefs`).

`recordVerification` changes (`apps/hub/src/lib/findings/service.ts` and route/prompt):

- Input accepts `runId?`, `force?`, `reason?`.
- Validate `runId` belongs to same target/campaign as finding (404/400 if not).
- Coverage evaluation:
  - `result === "verified"` and method in `rerun|artex_retest`: require `coverageStatus` for run
    covering ALL active member finding subject refs of the finding's vulnerability root. If not
    covered and `!force` -> throw `ApiError(409, "coverage_insufficient", details message naming
    missing subjects/unknown coverage)`. If `force`, require reason and set `coverage_ok=false`.
    Otherwise set `coverage_ok=true`.
  - `result === "verified"` and method `manual`/`other`: allowed; `coverage_ok=false`; if no note
    and no reason, require a note? Rule: require at least one of `note`/`reason` (400 otherwise).
  - Non-verified results: coverage_ok null unless run given and checked; no gate.
- Store `run_id`, `coverage_ok`, `force`, `reason` in `finding_verifications`; append feedback in
  phase 4.
- Recompute vulnerability packet after verification update. Lifecycle should move verified
  findings to done when all members verified.
- Prompt updates: verification plan and acceptance criteria require ingesting a rerun report as a
  run and verifying with `--run-id <runId>` (or `--force --reason` with explicit justification);
  mention coverage requirement. Include coverage status in finding detail response.

### 6.3 Decision factor and packet services

`apps/hub/src/lib/decisions/factors.ts`:

- `deriveFactors({ vulnerability, members, target, labels, intel, context, trust })` returns
  factor facts per section 4.3/4.4:
  - `severity`, `confidence`, `fix`, `lifecycle`, `time_sensitivity` from
    `@secure-hub/contracts/vulnerabilities`.
  - `criticality`/`environment`/`owner`: explicit target fields if not default `unknown`/null,
    else label fallbacks (`criticality:*` or `tier:*`; `env:*` or `environment:*`; `owner:*`).
    Record source as `target.criticality` or `label:criticality`.
  - `exposure`/`reachability` from `vulnerability_context` (context source + method + updated_at
    as as_of); default unknown with source `context.none`.
  - `exploitability.kev`: derive CVEs via `aggregateAdvisoryIds`; if CVE matches
    `intel_indicators` source `kev` -> yes with data (date added, ransomware flag) as_of
    `as_of_date`; else if at least one CVE and `intel_syncs(source='kev')` last_success_at exists
    -> no with as_of sync as_of; else unknown with detail reason.
  - `exploitability.epss`: max EPSS among CVEs from `intel_indicators` source `epss`; bucket via
    policy thresholds; unknown when no row; detail includes CVE, score, percentile, as_of.
  - `detector_trust`: from trust service (phase 4; before that always `{bucket:"unknown", known:false,
    source:"trust.not_available"}`). In phase 4 use worst active member rule trust; detail counts.

`apps/hub/src/lib/decisions/policy.ts`:

- `getActivePolicy()`: read `app_settings` key `decision_policy`; if absent return
  `DEFAULT_DECISION_POLICY`; validate with `DecisionPolicySchema`; invalid stored policy -> log
  and fallback to default with error surfaced in settings? Return stored only if valid.
- `setPolicy(actor, policyInput)`: validate; assign/retain id `default`; `version = existing
  version + 1` (or 1 if default); upsert app_settings; emit events? app_settings no event; record
  audit via `feedback_events`? Add `policy_updated` not in FEEDBACK_KINDS; skip or include? Keep
  `app_settings` updatedAt + optional packet history; document. Trigger `recomputeAllPackets()`
  synchronously (chunked; see 6.4); return policy.
- Reset endpoint/action `PUT` with default body? Support `PUT /api/v1/policy` with full policy
  (version ignored/incremented); CLI `policy set`.

`apps/hub/src/lib/decisions/packets.ts`:

- `computePacket(vulnerabilityId, deps?)`: load root vulnerability; if merged redirect to root or
  skip; load members, target+labels, intel map, context, trust; derive factors; call
  `evaluatePolicy(factorBuckets, policy)`; compute owner/due_at/recommended_action/confidence;
  rationale from evaluate + unknown factors + source notes; upsert `decision_packets`; append
  `decision_packet_history` only if (policy_version, lane, rank_score, factors hash) differs from
  latest row; return packet.
- `recomputeVulnerabilities(ids: string[])`: deterministic batch, skip merged targets; used by
  ingest/triage/verify/merge/split/context/acceptance.
- `recomputeAllPackets()`: iterate non-merged vulnerabilities in batches; used by policy update,
  intel sync, rebuild script. Also delete packets for merged vulnerabilities.
- `recommendedActionFor(...)`: lane-based defaults and fix-aware:
  - act_now/fix_now/plan: if fix metadata -> upgrade action; else if remediation strategy ->
    patch/change action; else if secret -> rotate; else investigate.
  - verify -> `verify_fix`; validate -> `validate_finding`; monitor -> `monitor`; accept -> `none`.
- `due_at = packet computed_at + policy lane sla_hours` (null when no SLA); deterministic per
  compute time; API/UI show.
- `owner = target owner/label fallback resolved in factors; copy to packet`.

`apps/hub/src/lib/decisions/service.ts`:

- `listQueue(filters)`: SQL join vulnerabilities (excluding merged, optionally excluding accept
  lanes unless include_accept), decision_packets, targets/campaigns; filters target slug, campaign
  slug, labels, lanes, owner, criticality, environment; order by lane order (CASE), rank_score
  desc, due_at asc nulls last, vulnerability created_at asc, id; aggregate member count and
  primary finding summary/severity/location/assets, top finding id, member tool list, detection
  summary; pagination + total. Return `{ items, total, page, pageSize, policy: {id,version},
  lanes }`.
- `getVulnerabilityDetail(id)`: follow merge redirect? Return root with `merged_from` list or
  redirect info; include vulnerability fields, packet (with factors/explanation), member findings
  (summary + key fields + tool/status/verification/detection/fingerprint + link URL), events,
  context, remediation plans, cluster memberships, coverage status summary, merge/split history.
- `queueForFinding(findingId)`: lookup vulnerability + packet for `getFinding` response.

### 6.4 Triggers for recomputation

- Ingest: after upserting findings, for each touched vulnerability call recompute (batch inside
  same transaction; if many, chunk). New findings in phase 0 no packet; phase 1+.
- Triage/updateFinding: after status/acceptance change, recompute finding's vulnerability.
- recordVerification: after update, recompute.
- Target update (catalog service): if criticality/owner/environment changed, recompute all
  vulnerabilities for target.
- Policy update: recompute all.
- Intel sync: recompute vulnerabilities whose member advisory IDs intersect changed identifiers
  (or all if sync metadata changed).
- Merge/split: recompute affected roots.
- Context put/import: recompute affected.
- Acceptance expiry sweep: reopen statuses then recompute.
- Packet history append conditions; don't append context/trust-only recomputes if factors hash
  identical.

### 6.5 Intel sync

`apps/hub/src/lib/intel/sources.ts` and `service.ts`, script `scripts/sync-intel.ts`:

- Sources:
  - KEV: CISA Known Exploited Vulnerabilities JSON. URL default
    `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`; override
    `KEV_FEED_URL` or `--kev-file <path>`. Parse `vulnerabilities[]` entries into
    `intel_indicators` rows: identifier_type `cve`, identifier uppercase `cveID`, source `kev`,
    data `{vendor, product, name, date_added: dateAdded, due_date, ransomware: knownRansomwareCampaignUse, notes}`,
    `as_of_date = catalogVersion` date? Use max dateAdded/as_of now date; store `lastSuccess` with
    `as_of_date` from feed `dateReleased` if present else fetch date.
  - EPSS: FIRST API batched `https://api.first.org/data/v1/epss?cve=CVE-...` (chunks of <=100
    CVEs); support local CSV `--epss-file <path>` (columns cve,epss,percentile). Parse rows into
    source `epss` data `{epss: number, percentile: number}` with `as_of_date` from `score_date`
    (API) or file date.
- `intel:sync` options: `--kev-file`, `--epss-file`, `--offline` (use fixtures/default files if
  provided), `--skip-kev`, `--skip-epss`, `--json`. Upsert indicators and `intel_syncs` in
  transaction; on source failure record `last_error` without wiping existing indicators; then
  recompute affected/all packets. Idempotent (upsert on PK). No network in tests; fixtures in
  `fixtures/intel/kev-sample.json`, `fixtures/intel/epss-sample.csv`.
- OSV advisory metadata (phase 3 optional): `--osv` fetch advisory fixed versions for CVEs via OSV
  API or local fixture; store source `osv` in `intel_indicators`; used to enrich fix metadata when
  adapter lacks fixed versions. Only implement if needed by Phase 3 acceptance; keep fixture-first.

### 6.6 Context and remediation

`src/lib/context/service.ts`:

- `getContext(vulnerabilityId)`, `putContext(actor, vulnerabilityId, input)`:
  - Upsert `vulnerability_context`; validate schema; if `vulnerability_id` is merged, apply to
    root? Reject with 409 `merged_vulnerability` or resolve root; use root.
  - Append `vulnerability_events(kind: "context", metadata: before/after)`; recompute packet.
  - Manual UI/API defaults method `manual`, source `operator`/`api`, confidence required? default
    `unknown` or if provided; allow explicit values only; don't infer.
- `importContext` script/CLI reads JSON `{items:[{vulnerability_id, exposure, ...}]}` or matches
  by `subject_key`/target? Implement by vulnerability id only for determinism; support optional
  target+campaign+subject_key lookup as convenience with exact match; report unmatched.

`src/lib/remediation/fix.ts`:

- `deriveFixMetadata(members, intel?)`: returns
  `{available, versions, package, ecosystem, purl, source}` from canonical `fix`, evidence
  `fixed_version`/`fixed_versions`/`patched_versions`/`installed_version`/`pkg_name`/`purl`
  (handle Aikido `patched_versions` arrays and Trivy `fixed_version`), OSV intel if enriched.
- Adapter updates (Phase 3; some in Phase 1):
  - Trivy vulnerability: `advisory_ids: [VulnerabilityID]` when CVE/GHSA/OSV-like;
    `fix: {available: !!fixed, versions: fixed ? [fixed] : undefined, package: pkgName,
    ecosystem/purl..., notes}`; `rule_id: "trivy:vulnerability:" + ...?` use stable rule key
    `vulnerability` or `AVDID`; for misconfig `AVDID/ID`, secret `RuleID`. Remove secret values
    still.
  - Aikido: `advisory_ids` from cve fields if present (`cve_ids`/`cve`/`cve_classes`? inspect
    fixture keys; map only real identifiers); `fix` from `patched_versions`/`affected_package`/
    `installed_version`; `rule_id` from `rule_id`.
  - SARIF: `rule_id = ruleId`; advisory IDs from `properties.cve`/`tags` matching CVE/GHSA/OSV;
    `fix` from properties if present (optional; don't invent).
  - security-audit/ARTEX: `rule_id` from category/check id when available; advisory ids from
    evidence if present; fix from remediation if structured.
  - Update `docs/ingestion.md` mappings and adapter tests.

`src/lib/remediation/plans.ts`:

- `draftPlan(vulnerabilityId)`: builds structured plan:
  - dependency upgrade: `{action_type:"upgrade_dependency", summary:"Upgrade <pkg> from <installed>
    to <fixed>", action:{package, ecosystem, purl, from_version, to_version, target_files?},
    validation:{command? from repo unknown; instructions:"Run target tests and re-run <tool>"},
    rollback:{instructions:"Revert package bump/lockfile"}, estimated_effort:"trivial" only if
    direct fixed version known? Use `small` default? Do not fake: `unknown` unless deterministic;
    set `breaking_risk:"unknown"`; owner from packet/target}`.
  - secret: `rotate_secret` with summary/detail from evidence without secret value; validation
    rerun secret scanner; rollback note.
  - config/code: `change_config`/`patch_code` with remediation strategy/code changes; validation
    from plan if present else generic; rollback note.
  - fallback `investigate`.
- `createPlan`, `listPlans`, `updatePlanStatus(actor, planId, patch)`: status transitions audited
  via `vulnerability_events` (kind `context`? add `plan`? update vulnerability_events kind list
  to include `plan`, or use feedback_events phase 4; for phase 3 store events with kind `context`?
  Better add kind `plan` to `vulnerability_events` check/documentation; migration 0005 no check
  constraint on kind, code accepts clean list includes `plan`). When status completed and
  `actual_effort_minutes` set, store; feedback phase 4.
- Plan status completion does not automatically set finding fixed/verified; prompts/UI instruct
  recording finding status/verification separately.

### 6.7 Feedback, trust, evaluation, metrics, acceptance expiry, clusters

`src/lib/feedback/service.ts` (Phase 4):

- `recordFeedback(actor, {vulnerabilityId?, findingId?, kind, payload})` insert.
- Writers (add inside existing transactions/services):
  - updateFinding: status change -> `triage_status`; if new status false_positive ->
    `false_positive`; risk_accepted -> `risk_accepted` payload includes expiry; duplicate ->
    `duplicate`.
  - recordVerification: `verification_verified|verification_failed|verification_blocked` payload
    `{method, coverage_ok, forced, run_id, rule_id?, tool?}`.
  - mergeVulnerabilities -> `merge`; split -> `split`; link dismiss -> `link_dismissed`.
  - ingest regression/re_detected when reopening fixed/verified -> `reopen`/`regression` (reuse
    existing regression event point).
  - acceptance expiry sweep -> `acceptance_expired`.
  - plan status change -> `plan_status` payload across completed/actual_effort.
- Backfill script `npm run feedback:backfill` idempotently maps existing `finding_events`
  (status_changed false_positive/risk_accepted/duplicate, note? no), `finding_verifications`,
  accepted/dismissed `finding_links`, regressions into feedback rows with `payload.backfilled=true`
  and a deterministic dedupe key: add `dedupe_key text UNIQUE` to feedback_events (migration 0006)
  to make backfill idempotent. Include column in schema.

`src/lib/trust/service.ts`:

- `getDetectorTrustStats(keys?)`: SQL aggregate feedback last 365 days grouped by tool + rule key
  (rule key = finding.rule_id or normalized category or "unknown"; resolved from feedback's
  finding id, fallback stored payload tool/rule_key at write time for merge/link? Store tool/rule
  in payload when writing verification/triage feedback to avoid joins after finding deletion).
  - fp = count false_positive kind; positive = count verification_verified; reopen = count reopen
    or regression related to rule; sample = fp + positive + reopen? Define:
    `sample = fp + positive` (evidence of truth), `fpRate = fp/sample`, `reopenRate = reopen/
    max(1, positive)`.
  - thresholds: sample < 5 -> unknown; else poor if fpRate >= 0.5 or reopenRate >= 0.3; trusted if
    fpRate <= 0.1 and reopenRate <= 0.1; else neutral.
- Factor derivation uses trust per active member: if any member rule poor -> poor; else if all
  active member rules trusted -> trusted; else if any neutral -> neutral; else unknown; detail
  includes counts/window and rule keys. Confidence packet capped low when poor (section 4.4).

`src/lib/decisions/evaluate.ts` + script `policy:evaluate`:

- Pure `evaluateCandidatePolicy(dataset, policy)`: dataset from stored packets (factors buckets)
  + outcomes (from feedback/final status: outcome label `verified_fixed|false_positive|
  accepted|open|failed`); evaluates candidate lanes/ranks using pure policy evaluator; returns:
  lane distribution, changed items count, top-K overlap with current, per-lane outcome mix, rank
  correlation/ordering against outcome priority (e.g. percentage of verified_fixed ranked above
  false_positive), list of changed examples.
- Script reads current DB (or `--snapshot <json>`), candidate policy file; prints JSON/table.
  Does not mutate DB. Include tests with fixture dataset.

`src/lib/metrics/service.ts` + API/page/scripts:

Define exact metrics (document in docs/interface.md and code comments? code self-describing):
- `findings_total`, `vulnerabilities_total`, `active_vulnerabilities`, `raw_to_unique_ratio` =
  detected findings / distinct active vulnerabilities (or findings created in window? Use current
  snapshot + window params).
- `verified_fix_rate` = evidence-backed verified results (coverage_ok true) / all verified+failed
  verification results in window.
- `false_closure_rate` = count findings verified (coverage_ok true) then regressed within 30 days /
  count evidence-backed verified findings (window).
- `reopen_rate` = regression/reopen events / findings fixed or verified in window.
- `merge_precision` = (accepted merges - merges later split) / accepted merges (needs track
  merges/splits via vulnerability_events/feedback); include raw merge/split counts.
- `queue_owner_coverage` = active queue vulnerabilities with owner non-null / active queue total.
- `queue_action_coverage` = active queue items whose recommended_action.type != "investigate" and
  summary non-empty / active queue total.
- `enrichment_coverage` = active vulnerabilities with context exposure or reachability known /
  active total.
- `kev_exposed_mttm_hours` = median hours from vulnerability created_at/first_seen to first
  verification_verified (or fixed status) for vulnerabilities with KEV yes + exposure internet/
  authenticated in factor packet history/current factors.
- `time_in_state` median hours by lane/status window (simplified using events; document
  definitions).
- `risk_weighted_resolved` = sum severity weights (critical 10, high 5, medium 2, low 1, info 0.5,
  unscored 0) of vulnerabilities with evidence-backed verified resolution in window;
  `effort_hours_recorded` = sum actual_effort_minutes/60 from completed plans in window;
  `weighted_risk_per_effort_hour` = risk_weighted_resolved / effort_hours_recorded when
  denominator > 0, with `effort_coverage_percent` of resolved vulns having effort recorded.
- API `GET /api/v1/metrics?campaign=&target=&from=&to=` returns window, definitions version
  `metrics_version: 1`, values, and coverage caveats.
- UI `/metrics` stat cards + tables (no charting library dependency); CLI `metrics`.
- Baseline report Phase 0 uses subset available then; script outputs JSON; record in traceability.

Acceptance expiry:

- Update `FindingUpdateSchema`/route/service to accept `risk_accepted_until`, `risk_accepted_reason`
  when status risk_accepted; store on findings; when status leaves risk_accepted clear fields.
- Sweep script `npm run decisions:sweep` (also safe to run via endpoint? script only):
  - Find findings `status = 'risk_accepted'` and `risk_accepted_until < now()`; set status
    `confirmed`, status_source hub, clear acceptance fields, insert event `status_changed` with
    note from reason + `acceptance_expired` feedback, recompute vulnerability packets.
  - Idempotent; report counts.
- Existing API/CLI support `--until`/`--reason` on status risk_accepted? CLI `findings status <id>
  risk_accepted --until <iso> --reason <text>`; validate reason/until required for risk_accepted.
- UI finding actions risk accepted prompts expiry/reason.

Clusters:

- `src/lib/remediation/clusters.ts`: create/list/get/update/delete cluster; add/remove
  vulnerabilities (same target/campaign only); deterministic suggestions:
  `suggestClusters(target, campaign)` groups active vulnerabilities by
  `(target_id, campaign_id, primary CWE family or normalized category, shared root subject prefix:
  same package pkg_name or same top-level module/dir)`; README/plan note suggestions are heuristic
  and require acceptance. API returns suggestions; cluster creation manual/agent.
- Queue item includes clusters; UI groups or badges; vulnerability detail cluster panel;
  `draftPlansForCluster(clusterId)` creates draft plans per unique fix metadata (group identical
  package+fixed_version into one plan linked to first vuln? Plans table per vulnerability; batch
  create one per vulnerability but dedupe action payload; or allow plan linking cluster? Keep
  simple: batch `POST /api/v1/clusters/:id/plans` creates draft plans for vulnerabilities in
  cluster that have none, returns created/skipped; verification remains per vulnerability.)
- Cluster membership changes don't alter routing/status.

## 7. API surface (new/extended)

All routes use existing auth helpers (`authenticateRequest(req, "read"|"write")`), error helper
`jsonError`, and zod `parseOrThrow`.

| Method + path | Scope | Behavior |
| --- | --- | --- |
| `GET /api/v1/queue` | read | Queue list with filters and packet; returns policy id/version + lanes |
| `GET /api/v1/vulnerabilities/:id` | read | Vulnerability detail + packet/factors/members/events/context/plans/clusters/coverage |
| `POST /api/v1/vulnerabilities/:id/merge` | write | Body `MergeVulnerabilitySchema`; performs audited merge; returns canonical detail |
| `POST /api/v1/vulnerabilities/:id/split` | write | Body `SplitVulnerabilitySchema`; performs audited split; returns original + new id |
| `PUT /api/v1/vulnerabilities/:id/context` | write | Body `VulnerabilityContextSchema`; upsert context, audit, recompute |
| `GET/POST /api/v1/vulnerabilities/:id/remediation-plans` | read/write | List / draft or create plan |
| `PATCH /api/v1/remediation-plans/:id` | write | Update status/owner/effort/validation; audit + recompute |
| `GET/PUT /api/v1/policy` | read/write | Read active policy; PUT validates, bumps version, recomputes all |
| `GET /api/v1/metrics` | read | Metrics window with definitions/caveats |
| `GET/POST /api/v1/clusters` | read/write | List (with suggestions) / create cluster |
| `GET/PATCH/DELETE /api/v1/clusters/:id` | read/write | Read/update/delete cluster |
| `POST/DELETE /api/v1/clusters/:id/vulnerabilities` | write | Add/remove members (body `{vulnerability_ids: []}`) |
| `POST /api/v1/clusters/:id/plans` | write | Batch draft plans for members |
| `GET/PATCH /api/v1/findings/:id` | read/write | Existing; response adds `vulnerability_id`, `decision` summary/root packet; PATCH accepts risk acceptance fields |
| `POST /api/v1/findings/:id/verification` | write | Existing; body accepts `run_id`, `force`, `reason`; coverage gate |
| `GET /api/v1/runs/:id` | read | Existing; include raw coverage doc + normalized subjects/source |
| `POST /api/v1/ingest/runs` | ingest | Existing; accepts `run.coverage`, canonical finding `advisory_ids`, `rule_id`, `fix`, target context fields |
| `POST /api/v1/findings/:id/links/:linkId/decision` | write | Existing; accept merges vulnerabilities; dismiss records feedback (phase 4) |

Validation errors: 400 `validation_error`; missing 404; coverage gate 409
`coverage_insufficient`; merge/split conflicts 409 (`already_merged`, `merge_cycle`,
`cannot_split_all_findings`, `cross_target_merge`); forced verification missing reason 400.

JSON schema route `/api/v1/schema/ingest` updates automatically from zod contracts.

## 8. CLI surface

Extend client/commands; preserve existing commands/options. Every new list/detail command supports
`--json`; error exit codes follow existing conventions (2 usage/validation, 3 auth/connection, 1
unexpected; 4 unchanged ingest partial).

- `secure-hub queue [--campaign] [--target] [--label ...] [--lane ...] [--owner] [--criticality]
  [--environment] [--include-accepted] [--page] [--page-size] [--json]` -> `GET /api/v1/queue`.
  Human table: Lane, Score, Severity, Vulnerability, Target, Owner, Due, Action, ID.
- `secure-hub vulns show <id> [--json]` -> detail; human prints lane/rationale/factors, owner,
  due, state, members, action.
- `secure-hub vulns merge <id> <other-id> [--note]`, `secure-hub vulns split <id> <finding-id>...
  [--note]` -> POST endpoints.
- `secure-hub findings verify <id> --result verified|failed|blocked --method ... [--run-id <id>]
  [--force --reason <text>] [--note] [--evidence <file>]`; update options and error output for
  409 coverage.
- `secure-hub findings status <id> risk_accepted --until <iso> --reason <text>` (validate required);
  other statuses unchanged.
- `secure-hub context set <vuln-id> --exposure <...> --reachability <...> --environment <...>
  --dependency-scope <...> --method <...> --source <...> --confidence <...> [--note]`;
  `secure-hub context import <file.json> [--json]`.
- `secure-hub plan draft <vuln-id>`, `secure-hub plan list <vuln-id>`, `secure-hub plan update
  <plan-id> --status <...> [--owner] [--effort-minutes] [--json]`.
- `secure-hub policy show`, `secure-hub policy set <file.json>` (or `--default` reset? implement
  set full JSON; document).
- `secure-hub metrics [--campaign] [--target] [--from] [--to] [--json]`.
- `secure-hub clusters list [--target] [--campaign]`, `clusters show <id>`, `clusters add <name>
  --target --campaign --vuln <id...>`, `clusters plans <id>` (minimal for agent workflow).
- `ingest` unchanged flags plus docs; `--dry-run` output includes new canonical fields if present.
- Help text/severity choices include `unscored`.

Tests: add `packages/cli/test/` tests for new option parsing/requests using the existing test
pattern (inspect `packages/cli/test/ingest.test.ts`; mock `fetch`/client without network).

## 9. UI surface

- **Findings page** (`/findings`): add view tab "Priority queue" (default per approved decision;
  if human decides queue page separate, implement as `/queue` + sidebar link instead). Queue view:
  - lane summary stat cards with counts (Act now, Fix now, Verify, Validate, Plan, Monitor);
  - filters: campaign/target/label/owner/lane/criticality/environment;
  - table columns: Lane, Rank score hidden or muted, Severity (+ unscored badge), Vulnerability
    title/target/owner, KEV/EPSS badge with as-of tooltip, confidence, due date/SLA, recommended
    action, member count/tool badges; row links vulnerability detail.
  - Existing "All findings" view keeps findings table and severity stats; add unscored badge
    style and filter option.
- **Vulnerability detail** (`/vulnerabilities/[id]`): header (title, severity, lifecycle/status,
  target, campaign, merged notice), decision panel (lane, matched rule, policy version, rank
  score, rationale lines, factor table: factor / bucket / value / source / as-of / confidence;
  unknown factors styled), owner/due/action, members table (tool, title/severity/status/
  verification/detection/fingerprint/finding link), merge/split actions with note + audit history,
  coverage status, context panel (phase 3), remediation plans (phase 3), cluster panel (phase 4),
  events timeline.
- **Finding detail** (`/findings/[id]`): add decision card linking to vulnerability detail and
  displaying lane/rationale summary; verification form includes run selector (recent runs for
  target/campaign + coverage match indicator) and forced override reason; verification history
  shows coverage_ok/forced badges.
- **Target form/page**: criticality select, owner input, environment select; target detail shows
  fields; update API calls.
- **Settings**: policy editor section (current policy version, JSON editor validated via API before
  save, reset-to-default action if implemented); intel sync status table (`intel_syncs` last
  success/as-of/error).
- **Runs detail**: coverage panel listing subjects/source (declared/inferred/unknown) and match
  modes.
- **Metrics page** (`/metrics`): window/campaign/target filters; stat cards for key metrics with
  definitions/caveat tooltips; tables for lane outcomes/trends. Add sidebar link.
- **Navigation**: sidebar adds Queue/Findings if separate, Metrics; existing links preserved.
- Styling follows existing components (`ui.tsx`, Tailwind classes, existing tokens); no new UI
  framework/library. Accessibility: tables have headers, buttons focusable, forms labeled.

E2E tests (Playwright, existing setup): update existing tests if findings default changes; add
flow tests in `tests/` for queue -> detail -> rationale, target context edit, link/merge/split
(phase 2), coverage-blocked verification (phase 2), context/plan (phase 3), metrics/cluster
(phase 4). Keep e2e changes aligned with seed-demo extensions: add demo fixtures demonstrating
KEV+exposed act_now (intel fixture rows), secret prod act_now, merged duplicate, verified fix,
coverage info; update `seed-demo.ts` accordingly per phase.

## 10. Phase work packages

Execute in order. Each phase is a complete, shippable slice with its own tests, docs, and gate.
All phases include updating `intent/prioritization-remediation/traceability.md` with actual file
paths and executed evidence.

### Phase 0 — Foundations, compatibility, and baseline

Goal: additive schema/contracts foundation, severity unscored, vulnerability backfill/mapping,
target context fields, baseline metrics, no user-visible ranking change yet.

Tasks (ordered):

1. Contracts:
   - `enums.ts`: add `unscored` severity + new enums from section 4.1; update
     `normalizeSeverity`, `SEVERITY_RANK`, `isSeverity`.
   - `schemas.ts`: severity default unscored; add canonical `advisory_ids`, `rule_id`, `fix`;
     target context fields; `RunCoverageSchema` + `run.coverage`; verification fields; fix schema;
     queue query schema; context/plan/merge/split/cluster schemas (section 4.2). Add new files
     `decisions.ts`, `coverage.ts`, `vulnerabilities.ts`, `weakness.ts` with schemas/types and
     pure helpers from sections 4.3–4.5; `identity.ts` export `IDENTITY_VERSION = 1`.
   - Export all from `index.ts`.
   - Update adapters for `unscored`: remove fallback-to-info for missing/unknown; preserve explicit
     informational -> info (audit each adapter: `six-phase.ts`, `unit-review.ts`, `sarif.ts`,
     `artex.ts`, `aikido.ts`, `trivy.ts`; update their tests and docs expectations).
2. Migration `0002_decision_foundation.sql` + `schema.ts` mirror (section 5.1), including
   backfill of existing findings to vulnerabilities and FK/NOT NULL.
3. Hub services minimal wiring:
   - `src/lib/vulnerabilities/service.ts` creation/resolution (1:1; alias write from phase 0 or
     phase 2? Create table aliases in phase 2; phase 0 just create vulnerability + link; alias
     introduced phase 2, ingest updated then).
   - Ingest service writes `vulnerability_id`, `advisory_ids`, `rule_id`, `fix`,
     `identity_version`; on new finding creates vulnerability. Backfill old findings already done
     by migration. Store target context fields only on target create from envelope; catalog
     create/update persists target context from API/UI (schemas extended but no UI fields required
     until phase 1; service accepts them).
   - `src/lib/metrics/service.ts`: baseline subset (`findings_total`, `vulnerabilities_total`,
     `raw_to_unique_ratio`, status/verification counts, link counts, reopens from events) +
     `scripts/report-metrics.ts` `npm run metrics:report` printing JSON; add root scripts
     `metrics:report` forwarding to hub workspace. Do not build phase 4 full metrics yet.
4. UI minimal compatibility: handle `unscored` badge/filter/stat (severity labels/styles in
   `components/ui.tsx`, `findings-table.tsx`, `filter-bar.tsx`, `findings/page.tsx`, stats).
   Ensure existing UI builds.
5. Docs: update `docs/supported.md`/`docs/ingestion.md` for `unscored` semantics, new optional
   canonical fields, target context fields; README limits/notes if needed.
6. Tests:
   - contracts: severity normalization/defaults/unscored, new schema validation, pure helper tests
     (CWE/advisory extraction, subject refs, coverage matcher, aggregation helpers, DEFAULT policy
     schema validation);
   - migration backfill integration test: create schema with migrations 0000+0001 only, insert a
     finding row, apply 0002, assert vulnerability created and finding linked; then apply remaining
     migrations for cleanup; ensure `resetSchema()` full migrations works;
   - integration: ingest creates vulnerability + canonical columns; existing lifecycle tests
     updated for unscored where applicable; severity constraint accepts unscored;
   - all existing tests updated for sixth severity.

Acceptance:
- `npm run typecheck`, `npm test`, `npm run test:integration` pass.
- `npm run db:migrate` applies 0002 on a fresh DB and existing rows backfilled (verified in test).
- `npm run metrics:report -- --json` outputs baseline JSON and completes without network.
- Existing API/UI flows remain functional; only visible change is `unscored` display where
  applicable.
- Baseline metrics recorded in traceability.

Rollback note: keep old app compatible except `unscored` rows; to roll back severity constraint,
map `unscored -> info` in data and restore old check before reverting app.

### Phase 1 — Rank-changing context and priority queue

Goal: versioned policy, decision factors/packets, KEV/EPSS sync, target criticality/owner/
environment, priority queue UI/API/CLI with rationale.

Tasks:

1. Migration `0003_intel.sql` + schema (`intel_indicators`, `intel_syncs`).
2. Contracts: implement `evaluatePolicy` and default policy fully (if not in P0), policy schema,
   packet/factor schemas; factor key typing. Unit tests for default policy cases:
   - KEV yes + internet high -> act_now
   - secret prod -> act_now
   - low/unknown confidence or unscored severity -> validate
   - fixed/resolved unverified (lifecycle verify) -> verify
   - critical/high prod/reachable/exposed/criticality/KEV -> fix_now
   - medium exposed -> plan; low/info -> monitor; done/accepted -> accept
   - custom policy override changes lane and increments version
   - points sum/explanation/tie determinism/unknown preservation.
3. Hub services:
   - `decisions/factors.ts`, `policy.ts`, `packets.ts`, `service.ts` per sections 6.3–6.4.
   - Intel sources/service + script `sync-intel.ts`; fixtures under `fixtures/intel/`; package
     scripts root+hub `intel:sync`; add offline fixture tests.
   - Catalog service/schema target fields persisted; envelope create target context; label
     fallbacks for owner/criticality/environment implemented in factor derivation.
   - Ingest/triage/verification/target update triggers recompute; script `rebuild-decisions.ts`
     (`decisions:rebuild`).
4. API:
   - `GET /api/v1/queue`, `GET /api/v1/vulnerabilities/:id`, `GET/PUT /api/v1/policy`.
   - `GET /api/v1/findings/:id` include vulnerability + decision summary; findings list maybe
     include lane? Keep existing shape but add optional `vulnerability_id` (or leave for detail;
     specify detail response addition). Ensure old consumers ignore extra fields.
5. CLI:
   - `queue`, `vulns show`, `policy show/set`, `findings show` prints decision, `findings list`
     accepts `--severity unscored` (existing validation via contracts).
6. UI:
   - Findings page priority queue view (default per approval) + lane stat cards + filters;
     `priority-queue-table`, `decision-panel`; new `/vulnerabilities/[id]` page (member list,
     merge/split controls hidden/disabled until phase 2); finding detail decision card; target
     form/page context fields; settings policy editor + intel status; unscored severity handling.
   - Fallback if decision is separate queue page: `/queue` page + sidebar link; same components.
7. Seed/demo: extend `seed-demo.ts` with target context + sample decision packets and intel
   fixtures? Seed can create findings then call recompute; include a healthy/unhealthy demo.
8. Docs: `docs/interface.md` (queue/API/CLI/policy/UI), `docs/ingestion.md` (target context
   fields, severity unscored, policy not ingest), `docs/agent-workflow.md` (decision display),
   README feature note.
9. Tests:
   - contracts policy/factor tests above;
   - hub unit tests for factor derivation with fixtures (severity aggregation, unknown handling,
     owner/criticality label fallback, secret detection, KEV yes/no/unknown, EPSS thresholds,
     fix factor, lifecycle aggregation, confidence capping);
   - integration: ingest -> packet created; intel fixture sync -> KEV/EPSS factors/as-of and lane/
     rank changed; target criticality/owner update recompute; policy PUT validates/bumps/recomputes/
     custom rule changes lane; queue service ordering/filtering/pagination; policy invalid -> 400;
   - CLI tests queue/policy/show;
   - Playwright: queue view renders lanes/rationale, policy change visible? (at least queue detail
     rational and target context edit); update existing e2e selectors.
   - No network in any test; intel uses local fixtures.

Acceptance:
- Fixture scenario: a high finding on an internet-exposed prod critical target with KEV ranks in
  `act_now` above an unexposed `info`/medium; queue payload includes factor sources/as-of and
  rationale; policy override changes lane and version; unknown severity appears in `validate`, not
  `info`; all suites pass; UI demo shows rationale.

### Phase 2 — Consolidation, merge/split, coverage-aware verification

Goal: one vulnerability for cross-tool duplicates with audited merge/split; coverage-declared
verification gate.

Tasks:

1. Migration `0004_consolidation_coverage.sql` + schema (section 5.3).
2. Contracts:
   - `VerificationCreateSchema` additions (run_id/force/reason refine);
   - coverage helpers/tests (subject normalization, prefix boundary, URL, packages, run covers
     refs, infer coverage rules);
   - merge/split schemas; vulnerability aggregation already in P0.
3. Hub services:
   - `vulnerabilities/service.ts` aliases, merge/split, root resolution, events, recompute hooks;
     update `decideLink` accept -> merge, dismiss feedback hook (phase 4 if not ready);
     update ingest alias lookup/write;
   - `coverage/service.ts` store/infer coverage in ingest (`ingestEnvelope`/upload); run detail
     include coverage; update ingest envelope/CLI/upload docs & dry-run;
   - `recordVerification` coverage gate + flags; update route/schema; update prompts
     (`prompt.ts`) verification plan/acceptance to require covered rerun run and `--run-id`
     workflow; finding detail includes coverage status; verification history fields.
   - CLI verify flags/error handling; CLI vulns merge/split; update prompt command output.
   - UI merge/split controls + member list + merge history; finding detail verification run
     selector/force reason + coverage badges; run detail coverage panel; vulnerability detail
     events.
4. Docs: identity/consolidation semantics (README "findings from different tools are linked,
   never merged" must change to: findings stay separate; accepted duplicate links merge
   vulnerability grouping while preserving findings/occurrences; split restores), coverage
   declaration + inference limits (`docs/ingestion.md`, `docs/supported.md`), verification gate
   and `--run-id` workflow (`docs/agent-workflow.md`, `docs/interface.md`), CLI help.
5. Tests:
   - contracts coverage and verification schema tests;
   - integration:
     - accept duplicate link merges two vulnerability records into one, moving findings, keeping
       occurrences/raw, audit events, packet recompute; queue shows one item; dismiss does not
       merge; split restores second vulnerability and aliases; cannot split all findings; merge
       cross-target/cycle errors; alias resolution on new finding after merge.
     - ingest with declared coverage (file prefix/url/package) stores rows; inferred scope paths
       stored as `inferred`; unknown when none; run API returns coverage.
     - verify with run covering subject succeeds coverage_ok true; uncovered run returns 409
       `coverage_insufficient`; force with reason succeeds coverage_ok false/forced; rerun without
       run_id blocked 409 unless force; manual verified allowed with note and coverage_ok false;
       unknown legacy run coverage blocked; verification recomputes packet lifecycle to verify/done.
   - CLI tests verify flags/merge/split; Playwright merge/split + coverage-block flow and seed demo
     coverage sample.
6. Acceptance:
   - Duplicate acceptance collapses queue items; split reversible; all merge/split audited.
   - Rerun verification cannot close an uncovered/unknown subject without explicit forced reason;
     verification rows carry coverage_ok/force; complete/partial reconciliation unchanged.
   - Existing lifecycle tests pass; all suites pass.

### Phase 3 — Exposure/reachability context, fix metadata, remediation plans

Goal: imported/manual context changes ranking; concrete fix metadata/plans for high-priority
items; prompts carry plan and coverage requirements.

Tasks:

1. Migration `0005_context_remediation.sql` + schema.
2. Contracts: context, remediation plan schemas; adapter canonical `advisory_ids`/`fix`/`rule_id`
   population and tests; docs mappings.
3. Hub:
   - `context/service.ts` + API `PUT /api/v1/vulnerabilities/:id/context` + CLI `context set/import`
     + audit + recompute; import file format + fixtures.
   - `remediation/fix.ts` adapters derive structured fix metadata (Trivy fixed version, Aikido
     patched versions, others evidence/remediation); ensure secrets never copy value.
   - `decisions/factors.ts` reads context exposure/reachability/environment/dependency_scope and
     fix states; unknown default preserved. Optional OSV advisory enrichment if needed for fixed
     versions; fixture + script flag.
   - `remediation/plans.ts` draft/list/update with audit + recompute; API routes; CLI `plan ...`;
     prompt integration in `apps/hub/src/lib/findings/prompt.ts`: include decision rationale/lane,
     context/factors, remediation plan action/validation/rollback, coverage-aware verification
     instructions and run id workflow; update acceptance criteria.
   - UI: vulnerability detail context panel/edit form with source/method/confidence/note, plans
     card (generate draft, edit status/owner/effort, display validation/rollback), finding detail
     prompt copy still works; target context already P1.
   - Metrics/factor points: verify default policy reaches/exposure effect; recommended action
     uses fix metadata/plan.
4. Docs: context schema/API/CLI and honest limits (no heuristic exposure guessing), fix metadata
   mappings, remediation plan fields, prompt updates, `docs/ingestion.md`/`supported.md` field
   additions.
5. Tests:
   - contracts adapter tests for Trivy/Aikido/SARIF/audit advisory/fix/rule extraction; context/
     plan schema validation; secret no-leak assertions preserved.
   - hub unit tests fix derivation/context factor/recommended action/plan draft.
   - integration: context PUT/import persists/audits/recomputes; reachability/exposure rank
     override fixture (reachable medium outranks unreachable high; unknown never treated as
     reachable); Trivy finding creates upgrade plan with package/installed/fixed version;
     plan status/update + actual effort; prompt includes plan/coverage/rationale; findings detail
     returns context/plan; audit events.
   - CLI tests context/plan; Playwright context edit rank change + plan card visibility.
6. Acceptance:
   - Context changes queue ranking deterministically with rationale/as-of; absent context remains
     unknown and does not demote below visibility.
   - A Trivy dependency finding drafts a concrete upgrade plan with fixed version; secret plan
     never contains secret value; prompts include plan + coverage gate.
   - All suites pass.

### Phase 4 — Feedback, calibration, metrics, acceptance expiry, clusters

Goal: close the loop: feedback records, detector trust affects confidence/ranking, policy
evaluation harness, metrics API/page, acceptance expiry sweep, root-cause clusters/batch plans.

Tasks:

1. Migration `0006_feedback_trust_clusters.sql` + schema (including `findings.risk_accepted_*`
   and `feedback_events.dedupe_key`).
2. Hub:
   - `feedback/service.ts` + writers in updateFinding, recordVerification, merge/split, link
     decision, ingest regression/reopen, plan status; backfill script `feedback:backfill`.
   - `trust/service.ts` + factor derivation integration + confidence cap; tests synthetic stats.
   - acceptance expiry fields in update schemas/services/API/CLI/UI (`risk_accepted --until
     --reason`), sweep script `decisions:sweep`; recompute packets.
   - `decisions/evaluate.ts` + `policy:evaluate` script (snapshot/candidate policy; outputs
     distribution, lane changes, top-K overlap, outcome mix, examples; no mutation/tests).
   - `metrics/service.ts` full definitions + `GET /api/v1/metrics` + CLI `metrics` + `/metrics`
     page; metric tests against seeded fixtures.
   - `remediation/clusters.ts` + API/CLI; suggestions (target/campaign + weakness family +
     shared package/module/dir), manual create/add/remove, batch draft plans; queue/vulnerability
     UI cluster badge/panel; prompts mention cluster/context? minimal.
   - `decision_packet_history` append on factor/lane/rank change; rebuild script uses it.
3. UI: metrics page + sidebar; feedback/acceptance expiry controls; cluster panel/queue badges;
   detector trust display maybe in decision factors detail.
4. Docs: feedback model/detector trust thresholds, metrics definitions + caveats, acceptance
   expiry, clusters, evaluation harness usage, new routes/CLI; update README features/limits.
5. Tests:
   - unit: feedback writer mappings/backfill idempotence, trust thresholds, policy evaluation
     replay/candidate changes, metric formulas on fixtures, cluster suggestion determinism.
   - integration: triage/verify/merge/reopen writes feedback; trust factor changes confidence/
     lane after enough feedback; acceptance expiry sweep reopens + feedback + packet recompute;
     policy evaluate script/snapshot; metrics endpoint returns expected values/window;
     cluster CRUD/membership/batch plans; packet history append/dedupe; backfill idempotent.
   - CLI tests metrics/clusters/status acceptance; Playwright metrics page + cluster panel +
     acceptance expiry UI path.
6. Acceptance:
   - All feedback sources record structured events; trust changes packet confidence with stored
     counts/window; expiry sweep reopens with audit/feedback; metrics API/page produces documented
     values with caveats; policy evaluation reads snapshot and reports changes without mutation;
     clusters group vulnerabilities and batch-draft plans while verification stays per-vulnerability.
   - Full suite + e2e pass; docs complete; traceability complete.

## 11. Agent execution protocol

Human review comes first. An executing agent must follow this protocol:

1. **Preconditions:** high-level intent approved and decisions recorded. Do not implement before
   explicit instruction naming the phase (e.g., "execute Phase 0" or "execute Phases 0 and 1").
2. **Start of phase:** read `high-level-intent.md`, `low-level-intent.md`, `traceability.md`, and
   the relevant current files/docs. Confirm clean working tree; if not, report and stop. Create
   branch `feat/priority-phase-<N>-<slug>` (do not push or amend existing commits). Do not edit
   unrelated projects/files.
3. **Implementation order:** contracts → migration + drizzle schema → hub services → API → CLI →
   UI → fixtures/demo seed → docs → tests (tests written alongside, not skipped). Keep diffs
   scoped to the phase; do not implement later-phase features early except shared schema/types
   explicitly in the phase.
4. **Migration discipline:** additive SQL with `IF NOT EXISTS` where applicable; update
   `schema.ts`; include/execute backfill tests; no destructive down migration; document rollback
   caveat in phase report.
5. **Verification before reporting:** run `npm run typecheck`, `npm test`, `npm run
   test:integration` (start Postgres via `docker compose up -d db` if available), `npm run build`,
   `npm run build -w @secure-hub/cli`; run phase-specific scripts/tests and e2e when environment
   permits. If a required service (Postgres/Docker/browser) is unavailable, state it explicitly
   and do not claim those checks passed. Never weaken/skip tests to pass.
6. **Traceability update:** after implementation, update `traceability.md` with real file paths
   (line references where useful), exact commands run, observed results, and any known gaps.
   Do not invent evidence.
7. **Phase report:** summarize changes, migrations, new routes/CLI/UI, tests/commands and results,
   assumptions/decisions taken under approved defaults, and follow-ups. Stop at the review gate;
   do not begin the next phase without new instruction.
8. **Escalation:** if a design issue, migration conflict, or failing environment blocks the
   phase, stop and report the concrete blocker/options rather than improvising beyond scope or
   silently changing the plan. If defaults conflict, choose the documented default and record it.

## 12. Program definition of done

- Phases 0–4 implemented and each phase accepted at its review gate.
- Migrations 0002–0006 apply cleanly on a fresh DB and on a copy with existing data; backfills
  verified.
- `npm run typecheck`, `npm test`, `npm run test:integration`, CLI build, hub build, and e2e pass
  in an environment with Postgres and browser.
- Decision queue explains every item from stored factors with policy version and sources.
- Merge/split, coverage-aware verification, context, remediation plans, feedback/trust, expiry,
  clusters, and metrics behave per acceptance criteria with tests and docs.
- `intent/prioritization-remediation/traceability.md` is complete and accurate.
- No secret values in canonical fields, packets, plans, logs, or tests; no network calls in
  tests; existing supported ingest formats and finding URLs remain compatible.
