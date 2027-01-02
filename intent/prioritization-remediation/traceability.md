# Traceability: Decision-First Prioritization and Remediation

Parent documents:
- [`high-level-intent.md`](./high-level-intent.md) — vision, scope, decisions.
- [`low-level-intent.md`](./low-level-intent.md) — execution plan and acceptance criteria.

Status: Implemented (phases 0–4) with the known gaps listed below. Commands in this file were run
in the workspace on 2027-01-01 unless marked not run.

## 1. Phase outcomes → implementation → evidence

| Phase | Intent outcome | Implementation | Evidence | Status |
| --- | --- | --- | --- | --- |
| 0 — Foundations | Unscored severity, additive schema, vulnerability backfill/linkage, target context fields, baseline metrics, compatibility | `packages/contracts/src/{enums.ts,schemas.ts,weakness.ts,vulnerabilities.ts,coverage.ts,decisions.ts}`; `apps/hub/drizzle/0002_decision_foundation.sql`; `apps/hub/src/db/schema.ts`; `apps/hub/src/lib/vulnerabilities/service.ts`; `apps/hub/src/lib/ingest/service.ts`; `apps/hub/src/lib/catalog/service.ts`; `apps/hub/src/lib/metrics/service.ts`; `apps/hub/scripts/report-metrics.ts`; adapter updates in `packages/contracts/src/adapters/*`; UI `components/ui.tsx`, `filter-bar.tsx`, `findings/page.tsx` unscored support; `test/integration/foundations.test.ts` | `npm run typecheck` passed; `npm test` passed; `npm run test:integration` passed incl. migration backfill test (`test/integration/foundations.test.ts`); `npm run metrics:report -- --json` completed (empty local dev DB: 0 findings) | Complete |
| 1 — Rank-changing context | Policy engine, factor derivation, packets, KEV/EPSS sync, queue API/CLI/UI, rationale, policy override | `packages/contracts/src/decisions.ts` (policy schema, default, `evaluatePolicy`, points/rules); `apps/hub/src/lib/decisions/{policy.ts,factors.ts,packets.ts,service.ts,filters.ts}`; `apps/hub/src/lib/intel/{sources.ts,service.ts}`; `apps/hub/scripts/{sync-intel.ts,rebuild-decisions.ts}`; `fixtures/intel/{kev-sample.json,epss-sample.csv}`; `apps/hub/drizzle/0003_intel.sql`; APIs `/api/v1/queue`, `/api/v1/vulnerabilities/[id]`, `/api/v1/policy`; CLI `queue`, `vulns show`, `policy show/set`, decision output in `findings show`; UI priority queue default view (`components/priority-queue-table.tsx`), `app/(main)/vulnerabilities/[id]/page.tsx`, `components/decision-panel.tsx`, target context fields, settings policy editor/intel status | `test/integration/decisions.test.ts` (packet creation/ranking, KEV+EPSS factors, unscored validate, target/policy recompute) passed; `contracts/test/decisions.test.ts` (policy lanes/points/explanation) passed; `npm run intel:sync -- --offline --json` => kev 1 record as of 2027-01-01, epss 2 records as of 2027-01-01; `npm run decisions:rebuild` recomputed 0 (empty dev DB) | Complete |
| 2 — Consolidation and coverage | Audited merge/split, aliases, coverage declarations/inference, coverage-gated verification | `apps/hub/drizzle/0004_consolidation_coverage.sql`; `apps/hub/src/lib/vulnerabilities/service.ts` (`resolveVulnerabilityForFinding`, `mergeVulnerabilities`, `splitVulnerability`); `apps/hub/src/lib/coverage/service.ts`; ingest coverage storage and alias resolution in `src/lib/ingest/service.ts`; `src/lib/findings/service.ts` (`recordVerification` gate, `decideLink` merge); routes `vulnerabilities/[id]/merge`, `.../split`; CLI `vulns merge/split`, verify flags; UI `components/vulnerability-actions.tsx`, verification run/force fields in `finding-actions.tsx`, coverage panel in run page; prompt coverage workflow; `test/integration/consolidation.test.ts` | `npm run test:integration` passed (merge/split audit, aliases, coverage storage/inference, 409 coverage gate, forced reason, manual note requirement); `npm run typecheck` passed; `npm run build` passed | Complete |
| 3 — Context and remediation | Context import/manual update, fix metadata, remediation plans, rank override, prompt integration | `apps/hub/drizzle/0005_context_remediation.sql`; `src/lib/context/service.ts`; `src/lib/remediation/plans.ts`; packets load context; routes `vulnerabilities/[id]/context`, `.../remediation-plans`, `remediation-plans/[id]`; CLI `context set/import`, `plan draft/list/update`; UI `components/context-form.tsx`, `remediation-plan-card.tsx`; prompt integration in `src/lib/findings/prompt.ts`; adapter `advisory_ids`/`fix`/`rule_id` updates in `packages/contracts/src/adapters/*`; `test/integration/context-remediation.test.ts` | `npm run test:integration` passed (exposure/reachability rank override, context audit, Trivy-like upgrade plan with fixed version, secret plan no secret value, prompt includes plan and coverage/run-id instructions); `npm test` passed | Complete |
| 4 — Feedback and calibration | Feedback events, detector trust, acceptance expiry, policy evaluation, metrics, clusters | `apps/hub/drizzle/0006_feedback_trust_clusters.sql`; `src/lib/feedback/service.ts`; `src/lib/trust/service.ts`; trust resolver integration in `src/lib/decisions/packets.ts`/`factors.ts`; `src/lib/decisions/sweep.ts` + `scripts/sweep-acceptance.ts`; `src/lib/decisions/evaluate.ts` + `scripts/evaluate-policy.ts`; full `src/lib/metrics/service.ts` + `/api/v1/metrics` + `/metrics` page + CLI `metrics`; `src/lib/remediation/clusters.ts` + cluster routes + CLI `clusters` + `components/cluster-panel.tsx`; feedback writers in findings/ingest/merge-split/plans; `scripts/backfill-feedback.ts`; `test/integration/feedback-calibration.test.ts`, `test/unit/evaluate.test.ts` | `npm run test:integration` passed (22→23 total incl. feedback/trust/expiry/metrics/clusters/backfill idempotence); `npm test` hub 2 passed; `npm run decisions:sweep` expired 0; `npm run feedback:backfill` inserted 0 skipped 0 (empty dev DB); `npm run policy:evaluate -- --candidate /tmp/policy.json` evaluated 0 vulnerabilities (empty dev DB) | Complete |

## 2. Design rules → implementation → evidence

| Low-level rule | Implementation | Evidence | Status |
| --- | --- | --- | --- |
| Additive migrations, no destructive changes; existing API/CLI/ingest compatible | Migrations `0002`–`0006` are additive/backfill; existing routes preserved; new fields optional in contracts; existing tests updated only for intentional unscored semantics and mock window | `npm run test:integration` includes legacy backfill test; all existing integration tests pass; `npm run build` route list intact | Verified |
| `unscored` distinct from `info`; unknown never mapped low | `packages/contracts/src/enums.ts` (`SEVERITIES`, `normalizeSeverity`); adapter updates; `decisions.ts` validate rule; `test/decisions.test.ts`; `test/integration/decisions.test.ts`; UI unscored badge/filter | `npm test` 43 contracts tests passed; integration unscored→validate test passed | Verified |
| Pure deterministic policy, versioned storage, rationale with factors/sources/as-of | `packages/contracts/src/decisions.ts`; `src/lib/decisions/{policy,factors,packets}.ts`; policy PUT recomputes; packet explanation/factors persisted | `decisions.test.ts` policy tests; integration policy version 2/3 recompute test; queue/rationale assertions | Verified |
| Vulnerability 1:1 on ingest; merge/split only via audited actions; aliases; reversible | `src/lib/vulnerabilities/service.ts`; `vulnerability_events`; aliases; `decideLink` accept merges; split restores | `consolidation.test.ts` merge/split/alias/event tests passed | Verified |
| Coverage declared/inferred/unknown; verification gate for rerun; forced reason audited | `coverage.ts`, `src/lib/coverage/service.ts`, ingest coverage storage, `recordVerification`, `finding_verifications.coverage_ok/force/reason`; UI/CLI/prompt | `consolidation.test.ts` coverage tests (declared, inferred, 409, forced, manual note) passed | Verified |
| Context validated with method/source/confidence/audit; no heuristic facts | `src/lib/context/service.ts` + route schema; `vulnerability_context`; `vulnerability_events(context)`; factor derivation unknown default | `context-remediation.test.ts` context/rank/audit tests passed | Verified |
| Fix metadata and plans never copy secret values | `contracts/vulnerabilities.ts` fix derivation; `src/lib/remediation/plans.ts` secret rotate branch with no secret value; Trivy secret canonical fields omit Match/Code | `context-remediation.test.ts` secret plan assertion; existing Trivy adapter secret tests passed | Verified |
| Feedback capture and detector trust affect confidence with stored counts/window | `src/lib/feedback/service.ts`; writers in `findings/service.ts`, `ingest/service.ts`, `vulnerabilities/service.ts`, `remediation/plans.ts`, `decisions/sweep.ts`; `src/lib/trust/service.ts`; 365-day stats thresholds (sample>=5; poor FP>=0.5 or reopen>=0.3) | `feedback-calibration.test.ts` feedback/trust→validate/low confidence/backfill tests passed | Verified |
| Metrics definitions/caveats exposed; policy evaluation does not mutate | `src/lib/metrics/service.ts` returns `caveats`/`window`; `src/lib/decisions/evaluate.ts` pure + script read-only; metrics page/API/CLI | `feedback-calibration.test.ts` metrics assertions passed; `test/unit/evaluate.test.ts` passed; script ran against local DB | Verified |
| No network in tests; fixtures for intel/context; tests cover new tables/services/routes | Intel fixtures under `fixtures/intel`; tests use file paths; no test fetch; integration covers new tables/services (routes exercised through services; Next build validates route compilation) | `fixtures/intel/*`; `syncKev({file})`/`syncEpss({file})` in tests; `npm test` / `npm run test:integration` passed without network | Verified |

## 3. Phase gates and verification record

Environment: Node v22.24.0, npm 10.9.9, local Postgres accepting on localhost:5432, Docker CLI not
available. Playwright browser/hub server not running.

### Phase 0

- Commands:
  - `npm run typecheck` — passed (hub, cli, contracts).
  - `npm test` — passed (hub 2, cli 4, contracts 43).
  - `npm run test:integration` — passed (6 files, 23 tests; includes migration backfill test in `apps/hub/test/integration/foundations.test.ts`).
  - `npm run build` — passed (Next build, route list includes all new routes).
  - `npm run build -w @secure-hub/cli` — passed (ESM dist/index.js 112.24 KB).
  - `npm run metrics:report -- --json` — completed on local dev DB (0 findings/vulnerabilities; baseline fields emitted).
- Baseline metrics JSON: local dev DB was empty, so baseline was 0 findings/0 vulnerabilities/0 links.
  Capture a populated baseline using `npm run metrics:report -- --json` against a copy of production
  data before rollout.
- Migration/backfill evidence: `foundations.test.ts` applies `0000`+`0001`, inserts a legacy
  finding, applies `0002`, asserts vulnerability created/linked, target context defaults, and
  `unscored` constraint acceptance.
- Known gaps: populated baseline not captured.

### Phase 1

- Commands:
  - `npm run typecheck` — passed.
  - `npm test` — passed.
  - `npm run test:integration` — passed (23 tests total).
  - `npm run build` — passed.
  - `npm run build -w @secure-hub/cli` — passed.
  - `npm run intel:sync -- --offline --json` — passed: KEV 1 record as of 2027-01-01; EPSS 2 records as of 2027-01-01; recomputed 0 (empty dev DB).
  - `npm run decisions:rebuild` — passed: recomputed 0 packets (empty dev DB).
  - `npm run test:e2e` — not run (no running hub/browser). `tests/e2e/findings.spec.ts` updated for queue/vulnerability flow but unexecuted.
- Queue/policy fixture evidence: `decisions.test.ts` verified KEV+EPSS+y high/prod/critical target
  lane `act_now`, unexposed high lane `plan`, unscored lane `validate`, policy version bumps with
  recompute, target criticality change recompute; `contracts/test/decisions.test.ts` covers default
  policy rules/points/explanation.
- Known gaps: Playwright e2e unexecuted; live intel network fetch not exercised in tests beyond
  the offline fixture path (a manual run before root script arg fix fetched live KEV successfully
  and was later overwritten by fixture sync in local dev DB).

### Phase 2

- Commands:
  - `npm run typecheck` — passed.
  - `npm test` — passed.
  - `npm run test:integration` — passed (integration includes `consolidation.test.ts`).
  - `npm run build` — passed.
  - `npm run build -w @secure-hub/cli` — passed.
  - `npm run test:e2e` — not run (environment).
- Merge/split and coverage-gate evidence: `consolidation.test.ts` asserts accepted duplicate link
  merges findings/vulnerabilities, events recorded, split restores and rejects splitting all
  findings, declared coverage rows and run API exposure, 409 coverage_insufficient for uncovered
  run, forced reason success with coverage_ok=false, manual note requirement, inferred coverage
  for `security-audit-skill` scope.
- Known gaps: UI merge/split/coverage flows covered by build/typecheck only, not browser e2e.

### Phase 3

- Commands:
  - `npm run typecheck` — passed.
  - `npm test` — passed.
  - `npm run test:integration` — passed (includes `context-remediation.test.ts`).
  - `npm run build` — passed.
  - `npm run build -w @secure-hub/cli` — passed.
  - `npm run test:e2e` — not run (environment).
- Context rank override and plan evidence: `context-remediation.test.ts` verifies medium reachable
  ranks above high unreachable in lane plan, high becomes fix_now with internet exposure, context
  audit event, Trivy-like dependency plan action with fixed version/validation/rollback, secret plan
  has no secret value, prompt includes remediation plans and coverage/run-id criteria.
- Known gaps: reachability/exposure is manual/import/API supplied only; no runtime/call-graph
  enricher implemented (deferred by approved scope).

### Phase 4

- Commands:
  - `npm run typecheck` — passed.
  - `npm test` — passed (hub unit evaluate tests 2 passed).
  - `npm run test:integration` — passed (23 tests total, incl. `feedback-calibration.test.ts`).
  - `npm run build` — passed.
  - `npm run build -w @secure-hub/cli` — passed.
  - `npm run decisions:sweep` — passed: expired 0 (empty dev DB).
  - `npm run feedback:backfill` — passed: inserted 0, skipped 0 (empty dev DB).
  - `npm run policy:evaluate -- --candidate /tmp/policy.json` — passed: evaluated 0 vulnerabilities (empty dev DB), no mutation.
  - `npm run test:e2e` — not run (environment).
- Metrics/trust/expiry/cluster evidence: `feedback-calibration.test.ts` verifies triage/verification
  feedback payloads, detector trust poor→validate/low confidence, acceptance detail validation and
  expiry sweep reopen+feedback+packet update, backfill idempotence, metrics values (verified fix
  rate 1, risk weighted 5, effort 1h, rate 5, false closure after regression), cluster suggestions,
  membership, batch plan drafting/skipping; `evaluate.test.ts` verifies policy replay metrics.
- Known gaps: UI metrics/cluster/e2e flows not browser-tested; metrics computed from sparse data
  report caveats and effort-normalized rate only when effort minutes are recorded.

## 4. Decisions and deviations log

| Date | Phase | Decision/deviation | Rationale | Approved by |
| --- | --- | --- | --- | --- |
| 2027-01-01 | All | Implemented the documented defaults from high-level intent section 8 (lanes, verification strictness, intel script with fixtures, target context fields + label fallback, context import/manual-only, duplicate-link acceptance merges vulnerabilities, policy in `app_settings`, phase-by-phase verification). | User instructed execution on the reviewed plan; defaults were pre-specified for agent execution. | Execution request |
| 2027-01-01 | 0 | `vulnerabilities.merged_into_id` was created in migration `0002` (rather than waiting for `0004`) to keep the drizzle schema single-table definition consistent. | Additive, no behavioral impact; `0004` covers aliases/events/coverage/verification columns. | Implementing agent |
| 2027-01-01 | 1 | Root package scripts forward arguments with trailing `--` so `npm run intel:sync -- --offline --json` reaches the hub script; `evaluate-policy` also accepts a positional candidate file. | npm consumed flags like `--offline`/`--candidate` at the root otherwise. | Implementing agent |
| 2027-01-01 | 2 | Manual verification is allowed with a note and recorded `coverage_ok=false`; rerun verification requires a covered run or explicit forced reason. | Matches verification policy default and keeps existing manual workflow possible while distinguishing evidence-backed closure. | Implementing agent |
| 2027-01-01 | 4 | Metrics `false_closure_rate` uses verification/reopen feedback windows (30-day regression), and effort-normalized rate is only reported where plan `actual_effort_minutes` is recorded; `effort_coverage_percent` exposes missing effort. | Avoid inventing effort values; keep metric definitions transparent. | Implementing agent |
| 2027-01-01 | All | E2E browser suite not executed in this environment; spec updated for queue → vulnerability → finding flow. | No running hub/browser in environment; reported explicitly rather than claimed as passing. | Implementing agent |
