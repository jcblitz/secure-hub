# Traceability: Decision-First Prioritization and Remediation

Parent documents:
- [`high-level-intent.md`](./high-level-intent.md) — vision, scope, decisions.
- [`low-level-intent.md`](./low-level-intent.md) — execution plan and acceptance criteria.

Status: Not started. This file is a live template. After each phase, the executing agent must
replace the placeholders with actual implementation file references, commands run, and observed
results. Do not record unexecuted commands or invented evidence.

## 1. Phase outcomes → implementation → evidence

| Phase | Intent outcome | Implementation (fill actual files/lines) | Evidence (fill commands + observed result) | Status |
| --- | --- | --- | --- | --- |
| 0 — Foundations | Unscored severity, additive schema, vulnerability backfill/linkage, target context fields, baseline metrics, compatibility | _pending_ | _pending_ | Not started |
| 1 — Rank-changing context | Policy engine, factor derivation, packets, KEV/EPSS sync, queue API/CLI/UI, rationale, policy override | _pending_ | _pending_ | Not started |
| 2 — Consolidation and coverage | Audited merge/split, aliases, coverage declarations/inference, coverage-gated verification | _pending_ | _pending_ | Not started |
| 3 — Context and remediation | Context import/manual update, fix metadata, remediation plans, rank override, prompt integration | _pending_ | _pending_ | Not started |
| 4 — Feedback and calibration | Feedback events, detector trust, acceptance expiry, policy evaluation, metrics, clusters | _pending_ | _pending_ | Not started |

## 2. Design rules → implementation → evidence

| Low-level rule | Implementation (fill) | Evidence (fill) | Status |
| --- | --- | --- | --- |
| Additive migrations, no destructive changes; existing API/CLI/ingest compatible | _pending_ | _pending_ | Not started |
| `unscored` distinct from `info`; unknown never mapped low | _pending_ | _pending_ | Not started |
| Pure deterministic policy, versioned storage, rationale with factors/sources/as-of | _pending_ | _pending_ | Not started |
| Vulnerability 1:1 on ingest; merge/split only via audited actions; aliases; reversible | _pending_ | _pending_ | Not started |
| Coverage declared/inferred/unknown; verification gate for rerun; forced reason audited | _pending_ | _pending_ | Not started |
| Context validated with method/source/confidence/audit; no heuristic facts | _pending_ | _pending_ | Not started |
| Fix metadata and plans never copy secret values | _pending_ | _pending_ | Not started |
| Feedback capture and detector trust affect confidence with stored counts/window | _pending_ | _pending_ | Not started |
| Metrics definitions/caveats exposed; policy evaluation does not mutate | _pending_ | _pending_ | Not started |
| No network in tests; fixtures for intel/context; tests cover every new table/service/route | _pending_ | _pending_ | Not started |

## 3. Phase gates and verification record

Fill one block per executed phase with exact commands and observed output (or explicit reason a
check could not run).

### Phase 0

- Commands:
  - `npm run typecheck` —
  - `npm test` —
  - `npm run test:integration` —
  - `npm run build` —
  - `npm run build -w @secure-hub/cli` —
  - `npm run metrics:report -- --json` —
- Baseline metrics JSON (paste or reference):
- Migration/backfill evidence:
- Known gaps:

### Phase 1

- Commands:
  - `npm run typecheck` —
  - `npm test` —
  - `npm run test:integration` —
  - `npm run build` —
  - `npm run build -w @secure-hub/cli` —
  - `npm run intel:sync -- --offline ...` —
  - `npm run decisions:rebuild` —
  - `npm run test:e2e` — (environment note)
- Queue/policy fixture evidence:
- Known gaps:

### Phase 2

- Commands:
  - `npm run typecheck` —
  - `npm test` —
  - `npm run test:integration` —
  - `npm run build` —
  - `npm run build -w @secure-hub/cli` —
  - `npm run test:e2e` — (environment note)
- Merge/split and coverage-gate evidence:
- Known gaps:

### Phase 3

- Commands:
  - `npm run typecheck` —
  - `npm test` —
  - `npm run test:integration` —
  - `npm run build` —
  - `npm run build -w @secure-hub/cli` —
  - `npm run test:e2e` — (environment note)
- Context rank override and plan evidence:
- Known gaps:

### Phase 4

- Commands:
  - `npm run typecheck` —
  - `npm test` —
  - `npm run test:integration` —
  - `npm run build` —
  - `npm run build -w @secure-hub/cli` —
  - `npm run feedback:backfill` —
  - `npm run decisions:sweep` —
  - `npm run policy:evaluate -- ...` —
  - `npm run test:e2e` — (environment note)
- Metrics/trust/expiry/cluster evidence:
- Known gaps:

## 4. Decisions and deviations log

Record any approved changes to the plan, defaults resolved during implementation, or deviations
with rationale and reviewer.

| Date | Phase | Decision/deviation | Rationale | Approved by |
| --- | --- | --- | --- | --- |
| | | | | |
