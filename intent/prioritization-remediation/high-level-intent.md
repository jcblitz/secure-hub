# High-Level Intent: Decision-First Prioritization and Remediation

Status: Proposed — for human review before implementation  
Date: 2027-01-01  
Area: Secure Hub prioritization, remediation, verification  
Companion documents:
[Universal vulnerability model](../../docs/universal-vulnerability-model.md),
[Prioritization and remediation proposal](../../docs/prioritization-remediation-proposal.md),
[Low-level implementation plan](./low-level-intent.md),
[Traceability](./traceability.md)

Requested decision: approve the vision, phase order, defaults, and the first execution slice.

## 1. Summary

Secure Hub already records findings reliably across tools. This program shifts it from a
stateful finding store to a decision-first system that maximizes risk reduced per engineer-hour.

The change is additive and compatible:

- A **vulnerability instance** becomes the unit of prioritization. Per-tool findings remain the
  provenance and assertion layer; they point at a vulnerability.
- A versioned, explainable **decision policy** turns decision factors into a lane, rank, owner, due
  date, and recommended action for each vulnerability.
- **Decision factors** come from real signals: target criticality/environment/owner, exploit intel
  (KEV, EPSS) with as-of dates, confidence and detector trust, reachability/exposure context, and
  fix metadata.
- **Verification** only closes work when a complete run actually covered the subject (coverage-aware
  verification), and outcomes feed back into calibration.
- The default surface becomes a **priority queue** with rationale, not a severity-sorted table.

The work is delivered in five reviewable phases (0–4). Each phase is independently shippable, keeps
existing API/CLI/UI behavior working, and ends at a human review gate.

## 2. Problem

Current prioritization is per-tool finding + single source severity:

- Duplicate tool findings double-count the same risk and create multiple work items.
- Severity alone cannot rank: an internet-exposed KEV medium outranks an unreachable high in dev.
- The hub has no explicit asset criticality, owner, or environment context.
- "Not detected" is based on complete/partial runs without knowing whether the subject was covered.
- Remediation lacks concrete fix metadata and a validation/rollback plan.
- Triage and verification outcomes are recorded but not used to improve ranking or detector trust.
- Missing severity is normalized to `info`, which silently understates unknown risk.

## 3. Vision

Every active work item answers five questions in one ranked queue:

1. **Is it real?** confidence, validation state, detector trust.
2. **Is it urgent?** KEV/EPSS with as-of dates, exposure, time-sensitive secrets.
3. **Is it important?** reachability, asset criticality, environment, business context.
4. **What do I do?** owner, due date, concrete remediation plan, validation and rollback.
5. **Did it work?** independent verification from a covered run, regression detection.

Target flow:

```
ingest adapters -> findings (assertions) -> vulnerability resolution
    -> factor collection (target, intel, context, fix, trust)
    -> versioned decision policy -> decision packet (lane, rank, rationale)
    -> priority queue / vulnerability view / API / CLI / agent prompt
    -> remediation plan -> fix -> covered rerun -> verification -> feedback
    -> recalibrated factors and policy
```

## 4. What changes for users and agents

| Area | Today | After |
| --- | --- | --- |
| Default screen | Findings sorted by severity | Priority queue grouped by lane with rationale, owner, due date, action |
| Unit of work | One tool finding | One vulnerability instance with member findings preserved |
| Ranking | Source severity | Explainable policy over severity, intel, exposure, criticality, confidence, fixability |
| Duplicates | Linked findings, still two rows | Accepted duplicates merge into one vulnerability; split is audited and reversible |
| Verification | Any call can mark verified | Rerun verification requires a run whose declared/inferred coverage includes the subject; manual verification is flagged |
| Remediation | Free-text strategy | Structured remediation plan (action, validation, rollback, owner) for high-priority items |
| Trust/calibration | Not used | Triage/verification/merge/reopen outcomes feed detector trust and policy evaluation |
| Unknown data | Often becomes `info` | Explicit `unscored` / `unknown`; visible in factors and never silently low |

## 5. Goals and success measures

| Goal | Success measure |
| --- | --- |
| G1 Explainable ranking | 100% of queue items carry lane, matched rule, factor values/sources/as-of dates, policy version, and rationale |
| G2 De-duplicated work | Raw findings vs unique vulnerabilities ratio measured; duplicate merges reduce work items without losing occurrences |
| G3 Context-aware priority | KEV/exposed items rank above unexposed high items; unreachable high ranks below reachable medium in fixture tests |
| G4 Trustworthy closure | Rerun `verified` results require covered subject; false-closure rate measurable; merges reversible with audit |
| G5 Actionable remediation | High-priority items have owner (when known) and a structured plan with validation/rollback or an explicit reason absent |
| G6 Feedback calibration | Detector trust and policy calibration use recorded outcomes; policy versions replayable |
| G7 Compatibility | Existing ingest formats, finding URLs, CLI commands, and data continue working through additive migrations |

Program guardrail metrics are defined in the low-level plan: false-closure rate, reopen rate,
false-merge rate, queue owner/action coverage, % vulnerabilities with exposure/reachability data,
KEV/exposed-critical mean time to mitigate, verified-fix rate, weighted risk reduced per
engineer-hour (starting with risk-weighted resolved count where effort is unknown).

Baseline values are captured in Phase 0 before behavior changes.

## 6. Scope and non-goals

In scope across phases 0–4:

- Explicit `unscored` severity and unknown-safe factor derivation.
- Vulnerability instances with audited merge/split and alias resolution.
- Versioned decision policy, decision packets, and factor provenance.
- Target criticality, owner, and environment context.
- KEV and EPSS intel sync with as-of dates and re-ranking.
- Coverage declarations on runs, inference where honest, and coverage-aware verification.
- Context ingestion for exposure/reachability/dependency scope (manual/imported; enricher
  framework ready for future runtime/call-graph integrations).
- Fix metadata, remediation plans, and agent prompt integration.
- Feedback capture, detector trust, policy evaluation harness, metrics API/page, acceptance expiry.
- Root-cause clustering with manual assignment and batch draft plans (verification stays per
  vulnerability).
- New queue/vulnerability views, CLI commands, docs, and tests.

Non-goals (deliberately deferred until this loop works):

- Broad cross-taxonomy mappings (CAPEC, ATT&CK, PCI/SOC2) and heavy export formats
  (STIX/OSCAL/CycloneDX).
- Full typed facet framework for every source; targeted canonical fields only (`advisory_ids`,
  `fix`, `rule_id`).
- Automated runtime call-graph analysis or agent-run infrastructure (uses existing agent/harness
  boundaries; context can be supplied by future enrichers).
- Auto-merging vulnerabilities without human/agent action.
- Rebuilding the per-tool finding identity model; existing identity remains valid.

## 7. Roadmap

| Phase | Outcome | Main risk | Review gate |
| --- | --- | --- | --- |
| 0 — Foundations | Additive schema/contracts, `unscored`, vulnerability linkage backfill, target context fields, baseline metrics, compatibility | Migration/backfill correctness; existing behavior drift | Baseline report + green suites |
| 1 — Rank-changing context | Policy engine, decision packets, KEV/EPSS sync, target criticality/owner, priority queue, rationale, policy API/CLI | Ranking trust and false precision | Demo queue with explainable ordering + policy override test |
| 2 — Consolidation and coverage | Audited merge/split, aliases, duplicate link acceptance merges, coverage declarations, coverage-aware verification | Bad merge or false closure | Merge/split/coverage integration evidence |
| 3 — Context and remediation | Context ingestion, fix metadata from adapters, remediation plans, rank override from exposure/reachability, prompts | Bad/incomplete context interpreted as fact | Rank override fixture + Trivy plan + prompt output |
| 4 — Feedback and calibration | Feedback events, detector trust, acceptance expiry, policy evaluation harness, metrics page, clusters/batch plans | Metrics complexity, tuning instability | Replay/metrics evidence + full e2e |

Each phase ends at a human review gate. An executing agent implements one phase, reports, and
stops unless explicitly told to continue.

## 8. Key design defaults proposed for approval

These defaults are detailed in the low-level plan; review them now so execution does not need to
stop for each choice.

1. **Vulnerability creation:** new ingest creates one vulnerability per finding identity (1:1). It
   is not automatically merged across tools. Cross-tool consolidation happens only through an
   accepted duplicate link or explicit merge, with audit and split.
2. **Lanes and order:** `act_now`, `fix_now`, `verify`, `validate`, `plan`, `monitor`, `accept`.
   Active queue hides `accept` by default.
3. **Ranking:** deterministic factor buckets + points within lane + documented tie-breakers. No
   opaque ML score. Rationale and factor sources are stored.
4. **Unknown severity:** new enum value `unscored`; missing/unmapped source severity maps to
   `unscored`; explicit informational maps to `info`. Existing `info` rows are unchanged.
5. **Intel:** KEV and EPSS fetched by an idempotent script with local fixture/offline support;
   as-of date stored and shown. No network dependency in tests or ingest.
6. **Verification gate:** `verified` via `rerun`/`artex_retest` requires `run_id` whose coverage
   covers the vulnerability's active subject(s); otherwise 409 unless explicit `force` + reason.
   `manual` verification is allowed but recorded with coverage false and shown distinctly.
   Legacy runs without coverage count as unknown, not covered.
7. **Coverage source:** declared in the ingest envelope has priority; simple inferred coverage from
   explicit run scope is allowed and labeled `inferred`; otherwise `unknown`.
8. **Target context:** explicit target fields (`criticality`, `owner`, `environment`) are primary,
   with label fallbacks (`owner:*`, `criticality:*`, `tier:*`, `env:*`, `environment:*`) for
   existing data.
9. **Reachability/exposure:** provided through a validated context API/CLI/import with method,
   source, confidence, and audit. No heuristic guessing presented as fact; absent data is
   `unknown`. Enricher interface is ready for future runtime/call-graph sources.
10. **Duplicate link acceptance:** accepting a probable duplicate link merges the two vulnerability
    instances while preserving both finding rows, occurrences, and audit; split restores separate
    vulnerabilities.
11. **Policy storage:** default policy in contracts; overrides stored in `app_settings` under
    `decision_policy`; each override increments `policy.version`; full recompute on change.
12. **Review gates:** agent stops after each phase; traceability updated with real paths/evidence.

## 9. Decisions requested

1. Approve the vision, scope, and phase order above.
2. Confirm or amend the lane list/order and the default policy behavior (KEV+exposed and
   prod-secret => `act_now`; low confidence/unscored => `validate`; fixed-unverified => `verify`;
   critical/high exposed/reachable/important/prod => `fix_now`; rest => `plan`/`monitor`).
3. Confirm the verification gate strictness (rerun requires covered run; manual allowed but flagged).
4. Confirm whether the default findings screen becomes the priority queue or a new queue page with
   findings retained as default.
5. Confirm Phase 1 as the first implementation slice once Phase 0 lands (or authorize Phase 0+1
   together).
6. Confirm that context import/manual context is acceptable as Phase 3's first exposure/reachability
   source, with automatic runtime/call-graph integration deferred.

If approved as written, the defaults in section 8 are the contract for agent execution.
