# Proposal: maximize prioritization and remediation value

Status: proposal. Last updated: 2027-01-01.
Companion to [Universal vulnerability model](universal-vulnerability-model.md). Implementation plan:
[high-level intent](../intent/prioritization-remediation/high-level-intent.md) and
[low-level intent](../intent/prioritization-remediation/low-level-intent.md).

This proposal turns the universal model into a concrete plan for the outcome that matters: reducing
real risk per unit of engineering effort. It defines the minimum decision-critical data, the
ranking policy, the enrichment and remediation loops, the feedback calibration, and a phased
rollout with measurable success criteria.

## 1. Problem and objective

Secure Hub is already good at stateful ingestion: canonical envelope, per-tool adapters, stable
identity, reconciliation, triage vs verification, and cross-tool suggestions. That makes it a
reliable system of record. It does not yet maximize prioritization or remediation effectiveness,
because the current unit of work is the per-tool finding and prioritization is driven by a single
source severity value.

The objective is to maximize **risk reduced per engineer-hour** while keeping false closures and
false merges near zero. Concretely, the hub should answer five questions for every work item:

1. Is it real? (validation, confidence, detector trust)
2. Is it urgent? (active exploitation, exposure, time sensitivity)
3. Is it important? (asset criticality, reachability, business/data impact)
4. What exactly do I do? (fix action, target, validation, owner)
5. Did it work? (coverage-aware verification, regression monitoring)

Everything else in the universal model is enrichment that should earn its place by changing one of
those answers.

## 2. Design principles

- **Decision-first.** Only add a field if it changes ranking, action, or verification. Keep the
  rest as optional progressive enrichment.
- **Explicit, explainable policy.** Rank with a versioned policy whose inputs and rationale are
  shown for each item. No opaque composite number.
- **Evidence over completeness.** Reachability and exposure outrank extra taxonomy; fix metadata
  outranks broad cross-mapping; verification coverage outranks richer descriptions.
- **Unknown stays unknown.** Missing data never silently becomes "low" or "safe"; it lowers
  confidence and is visible in the queue.
- **Human-in-the-loop for destructive decisions.** Consolidation, false-positive closure, and risk
  acceptance require attribution and audit; AI output is a suggestion until backed by evidence.
- **Feedback closes the loop.** Outcomes (triage, verify, merge, reopen) recalibrate ranking and
  detector trust.
- **Additive rollout.** Existing tool rows, envelopes, and API shapes remain valid; new data is
  optional and defaulted to unknown.

## 3. Minimum decision-critical model

On top of the universal core, add these fields/entities in priority order. All are optional at
ingest and default to explicit unknown.

### 3.1 Vulnerability instance

Promote the real defect to its own entity so multiple tool findings point at one vulnerability.

- `vulnerabilities`: target, campaign, subject/asset, primary weakness (CWE), canonical location,
  instance discriminator, identity version, lifecycle pointers.
- Findings keep their per-tool identity and payload but reference `vulnerability_id`; one finding
  is one assertion, many findings can assert one vulnerability.
- Relations: duplicate, parent/child, same-root-cause cluster, alias (`tool + fingerprint`).
- Merge/split is a first-class audited action with reason, actor, confidence, and reversible
  history. Measured merge precision is a health metric.

### 3.2 Decision factors (per vulnerability)

- **Reality/confidence**: tool confidence, validation state (`asserted`, `reproduced`,
  `disputed`), detector historical false-positive signal for this rule/target.
- **Exploitability**: KEV flag + date, EPSS + date, exploit maturity, SSVC-style Exploitation /
  Automatable / Technical Impact inputs.
- **Exposure/reachability**: internet-facing, authenticated/privilege required, runtime or
  code-path reachable, environment (prod/staging/dev), dependency scope (runtime/dev/test).
- **Importance**: asset criticality, data classification, blast radius/tenant impact, service
  tier.
- **Fixability**: fix action type, fixed version/patch availability, breaking-change risk,
  estimated effort, autofixable, owner/team, SLA due date.
- **Urgency class**: `act_now` for actively exploited, exposed critical, or leaked credentials;
  `fix_now`, `plan`, `monitor`, `accept`. Urgency is a lane, not another severity value.

### 3.3 Derived decision packet

A read-model per vulnerability containing: lane, rank within lane, factor values, factor sources,
policy version, computed at timestamp, confidence, explanation string, owner, due date, and
recommended remediation action. The packet is derived and re-computed on relevant events (ingest,
intel refresh, asset change, triage, verification) without mutating source facts.

### 3.4 Coverage model on runs

Replace the complete/partial boolean for prioritization purposes with an explicit coverage
declaration: which assets, files, packages, endpoints, rules, and scanners were in scope. "Not
detected" only supports a fixed conclusion when the earlier finding's subject was covered.
Otherwise the finding remains `unverified` with reason `out_of_scope` or `partial_coverage`.

## 4. Ranking policy

Use a small, explainable, configurable policy instead of one score:

1. **Hard lanes first.** Active exploitation/KEV with exposure, or leaked credentials inside their
   exposure window, enter `act_now` regardless of CVSS.
2. **Rank within a lane** by expected risk reduction per cost:

   ```
   priority ~ (P_real * P_exploitable_reachable * impact * timeliness) / fix_cost
   ```

   Implement factor buckets (e.g. high/medium/low/unknown) with documented mappings rather than
   multiplying floating-point guesses; break ties by due date, exposure, then asset criticality.
3. **Confidence gating.** Low-confidence items are queued for validation first, not silently
   dropped or promoted. Unmapped severity is `unscored`, not `info`.
4. **Policy is data.** Store policy id/version and inputs per packet so rankings are reproducible
   and explainable ("ranked here because KEV=yes, prod internet-facing, EPSS 0.93, fixed version
   available").
5. **Organization overrides.** Allow per-org/asset-type weights, accepted-risk expiry, and
   compensating-control evidence to adjust lanes, with audit.

## 5. Enrichment engines

These produce the inputs that actually change rank; each should record provenance and as-of dates.

- **Exploit intel sync**: KEV, EPSS, OSV/NVD advisory refresh scheduled independently of ingest.
  Refresh updates decision factors and triggers re-ranking; as-of dates are shown. No re-ingest
  required.
- **Asset criticality and ownership**: join labels, service catalog, repo owners/codeowners, and
  environment metadata. Expose owner and criticality on every queue item.
- **Reachability and exposure**: for SCA, dependency graph and runtime/call-graph reachability
  (import SBOM/Trivy package graph, optional runtime agents or lockfile analysis); for SAST, entry
  point/dataflow reachability when the tool provides it; for DAST/network, internet exposure and
  auth level. Every result carries method and coverage confidence; absence of reachability data is
  `unknown`, never "unreachable".
- **Fix metadata**: normalize fixed versions, patch/advisory links, upgrade paths, and
  breaking-change heuristics from existing SCA facets; derive a concrete remediation action plan.
- **Dedup assistance**: deterministic keys plus optional similarity suggestions; every merge
  recorded with score and algorithm version. Never silently auto-merge across weakness classes.

## 6. Remediation execution loop

Prioritization only converts to risk reduction if fixes are executed and proven.

- **Remediation plan**: structured action (upgrade to version X, patch file, rotate secret, change
  config, compensating control), target subject, expected change, validation command/test,
  rollback, and owner.
- **Pre-check**: reproduce the issue or confirm the invariant before editing where practical.
- **Execute**: human or agent works on a branch/campaign; record commits/PRs against the
  vulnerability.
- **Independent verification**: fresh session and clean checkout re-run the originating detector
  (or an equivalent test) with coverage awareness. Verification result is recorded by a
  deterministic validator, not by model prose. Capture method, evidence, commit verified, coverage,
  timestamp.
- **Regression guard**: later complete runs that cover the subject reopen fixed/verified items with
  a `regressed` event (existing behavior) and inherit the earlier decision packet for comparison.
- **Systemic fixes**: root-cause clusters produce one remediation plan that resolves many
  vulnerability instances; closure requires verifying the cluster's subjects.

## 7. Actionable surfaces

- **Priority queue (default screen)**: lanes with top-ranked items, owner, due date, one-line
  rationale, confidence, and recommended action. Detail view keeps the full record and factors.
- **Explainability**: every item shows the policy factors, their sources/acquisition dates, and
  why it moved lanes.
- **Root-cause groups**: group instances by weakness + root cause cluster; bulk actions only where
  safe (accept with expiry, assign owner, enqueue verification).
- **Agent handoff**: remediation and verification prompts include the exact target ref, validation
  command, acceptance criteria, coverage expectation, and forbidden actions; finding content stays
  untrusted data.
- **API/CLI**: expose decision packet, lane, rationale, factors, policy version, and owner so
  agents and dashboards use the same ordering as the UI.

## 8. Feedback, calibration, and metrics

Store every outcome as a feedback event: triage change, false-positive/disputed decision,
merge/split, verification result, reopen/regression, accepted risk expiry, remediation effort
(optional estimate vs actual).

- **Detector trust**: rolling false-positive and reopen rates per rule/tool; use as a confidence
  input and to flag rules needing suppression or tuning.
- **Policy calibration**: periodically compare ranked lanes against actual verified outcomes;
  adjust factor buckets/weights transparently with a new policy version.
- **Offline evaluation harness**: replay historical runs against candidate policies and measure
  ranking quality before shipping.

North-star and guardrail metrics:

| Metric | Direction | Purpose |
| --- | --- | --- |
| Weighted risk reduced per engineer-hour | up | primary effectiveness measure |
| Unique actionable vulnerabilities / raw findings | down | dedup and noise reduction |
| Queue items with owner + recommended action | up toward 100% | actionability |
| Verified-fix rate (evidence-backed, coverage-aware) | up | remediation quality |
| False-closure rate (verified fixed but later confirmed) | down | verification validity |
| Reopen/regression rate | down | fix durability |
| False-merge rate / merge precision | precision up | dedup safety |
| KEV or exposed-critical mean time to mitigate | down | urgent risk control |
| % vulnerabilities with reachability/exposure data | up | enrichment coverage |
| Mean time in each state by lane | down | workflow throughput |

## 9. Phased rollout

### Phase 0 — Foundation and baseline (small)

- Define the policy spec, factor buckets, decision-packet schema, and lane definitions.
- Define coverage declaration and keep current complete/partial semantics compatible.
- Instrument baseline metrics: raw findings vs unique vulnerabilities (manual estimate), verified
  coverage, reopen rate, queue owner/action coverage.
- Add decision-critical fields as optional, defaulted-to-unknown, without breaking adapters.

### Phase 1 — Rank-changing context (highest value per effort)

- Exploit intel sync (KEV/EPSS/OSV) with as-of dates and re-rank events.
- Asset criticality and ownership joins from labels/catalog/owners.
- Explicit ranking policy + decision packets + lane-based priority queue and explainability.
- Time-sensitive lane for leaked secrets and actively exploited exposed issues.
- Acceptance: priority queue explains every top item from stored factors; KEV/exposed items rank
  above unexposed high-CVSS items; metrics baseline recorded.

### Phase 2 — De-duplication and coverage

- Vulnerability instance table and finding-to-vulnerability linkage with audited merge/split.
- Alias mapping for `(tool, fingerprint)` and identity versioning.
- Coverage declarations and coverage-aware reconciliation; verification requires covered subject.
- Acceptance: merging duplicate tool findings preserves both raw occurrences; merge precision
  measured; "not detected" on uncovered subjects does not support closure.

### Phase 3 — Reachability, exposure, and fix metadata

- SCA dependency/runtime reachability enrichment; exposure context ingestion.
- Fix metadata normalization and remediation plans with validation commands and rollback.
- Acceptance: reachable/exposed ranking overrides raw severity; every high-priority item has a
  concrete remediation action with owner.

### Phase 4 — Execution loop, calibration, and systemic work

- Independent verification workflow with deterministic adjudication; regression tracking.
- Feedback capture, detector trust scores, policy calibration, offline evaluation harness.
- Root-cause clustering and batch remediation plans.
- Acceptance: metrics targets reviewed; verified-fix and false-closure rates measured; policy
  changes are versioned and replayable.

## 10. Deliberately deferred

Low decision value relative to cost; revisit after the loop above works:

- Broad cross-taxonomy mappings (CAPEC, ATT&CK, PCI/SOC2) beyond what classification needs.
- Heavy export formats (STIX, OSCAL, CycloneDX) — useful for compliance exchange, not ranking.
- Elaborate evidence/provenance ontology beyond per-field origin, confidence, and audit.
- Deep facet schemas for every source type before reachability and fix metadata exist.

## 11. Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| Composite score feels authoritative on sparse data | Bucketed factors, visible unknowns, confidence per packet, no false numeric precision |
| Reachability data is incomplete and misleading | Store method + coverage; unknown never means unreachable; don't let missing data demote below visibility |
| Bad merges hide distinct issues | Confidence thresholds, human review, audited reversible merges, measured precision |
| Verification says fixed when the scan was partial | Coverage-aware closure; block verification claims for uncovered subjects |
| Ranking becomes a black box | Policy id/version and factor rationale stored per item; replayable |
| Model bloat slows adapters and triage | Decision-critical core only; optional enrichment; defer list above |
| Agents mutate state without evidence | Existing rule: model prose never sets verified; validator records results |
| Secrets/PII leak into derived records | Never store secret values; hash/mask; sensitivity flags and redaction |

## 12. Decisions requested

1. Approve the decision-first scope: ranking policy, decision packets, coverage-aware verification,
   and vulnerability-level consolidation ahead of broad taxonomy work.
2. Confirm the north-star metric (`weighted risk reduced per engineer-hour`) and guardrail metrics.
3. Approve Phase 1 as the first implementation slice (intel sync, criticality/ownership joins,
   policy + priority queue).
4. Decide whether reachability enrichment is in-product (parsing SCA dependency graphs/runtime) or
   via integration, and what the first supported source is (Trivy is the natural start).
