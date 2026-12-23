# Traceability: Trivy Support

This document maps the implementation back to the two intent documents:

- [`high-level-intent.md`](./high-level-intent.md) — why we are doing this and how we know it worked.
- [`low-level-intent.md`](./low-level-intent.md) — the agreed design and execution plan.

Read the chain in either direction: a high-level outcome points to the low-level rule that defines
it, which points to code and to the evidence that proves the behavior.

## 1. High-level outcomes → low-level rules → implementation → evidence

| High-level intent | Low-level intent | Implementation | Evidence |
| --- | --- | --- | --- |
| CLI ingests native Trivy JSON (`secure-hub ingest trivy`) | §2 Entry points; §5 Phase 2 | `packages/cli/src/commands/ingest.ts:61` (`trivy` subcommand), `packages/cli/src/ingest.ts:224` (`ingestTrivyFiles`) | CLI build + dry-run on `fixtures/trivy/findings.json` produced a `tool: "trivy"` envelope with 4 findings; existing CLI tests still pass. |
| Target-screen upload recognizes Trivy JSON | §2 Entry points; §3.7 Detection; §5 Phase 2 | `apps/hub/src/lib/ingest/upload.ts:109` (`shape === "trivy"`, rank 2), `apps/hub/src/components/import-findings.tsx` copy, `apps/hub/src/app/(main)/settings/page.tsx` example | Integration test `imports a Trivy JSON report from the target upload` (`apps/hub/test/integration/ingest.test.ts:371`). |
| Vulnerabilities, misconfigurations, and secrets map to canonical findings with severity, status, location, evidence, remediation, CWE, and stable fingerprints | §3.3 Vulnerability, §3.4 Misconfiguration, §3.5 Secret | `packages/contracts/src/adapters/trivy.ts`: `vulnerabilityFinding` (`:68`), `misconfigurationFinding` (`:172`), `secretFinding` (`:262`), `parseTrivy` (`:325`) | Unit tests under `describe("Trivy adapter")` (`packages/contracts/test/adapters.test.ts:297`): report mapping, OS/language vulnerabilities, misconfigurations + PASS skipping, secrets, UNKNOWN severity, EXCEPTION, missing fixes. |
| Re-ingesting the same report updates instead of duplicating; reordering results does not change identity | §3.3–§3.5 fingerprints; §1 invariants | Deterministic composite fingerprints in `trivy.ts`; `dedupeFindings`; existing upsert in `apps/hub/src/lib/ingest/service.ts` (unchanged) | Unit test `produces the same fingerprint set when results and findings are reordered` (`adapters.test.ts:399`); existing integration lifecycle tests cover idempotent upsert for the shared ingest path. |
| A complete clean scan reconciles missing findings; filtered scans can be marked partial | §1 invariants; §3.1 input; §3.2 run status; §3.6 | `parseTrivy` accepts missing/empty `Results` for `SchemaVersion >= 2` and returns `runStatus: complete` unless `options.partial`; CLI/upload inherit `--partial` / partial checkbox | Unit test `treats clean reports as complete runs and detects them` (`adapters.test.ts:457`); existing integration reconciliation tests cover the shared envelope semantics; docs call out filtered scans → `--partial`. |
| Finding detail and prompts expose Trivy evidence; verification prompt tells an agent to rerun Trivy | §2 Entry points; §3.3–§3.5 mapping | Structured evidence/remediation/source metadata in `trivy.ts`; `verificationPlan` branch `tool === "trivy"` (`apps/hub/src/lib/findings/prompt.ts:41`) | Dry-run fixture output inspected for structured evidence/remediation; imported rows asserted in integration test; docs updated (`docs/agent-workflow.md`, `docs/ingestion.md`). |
| Existing tools, generic SARIF, API routes, and DB schema are unaffected | §1 invariants; §4 file ownership | No changes to `packages/contracts/src/adapters/{aikido,artex,sarif,six-phase,unit-review}.ts`, ingestion service, or migrations. Only additive detection/export/UI/doc changes. | `npm run typecheck`, `npm test` (28 contracts + 4 CLI), `npm run test:integration` (11 tests) all pass. |
| Mapping documented, fixture added, tests/typecheck/build pass | §4 file map; §5 Phases; §6 Acceptance criteria | `fixtures/trivy/findings.json`, docs (`README.md`, `docs/ingestion.md`, `docs/agent-workflow.md`), tests | Listed verification commands pass; see §3 below. |

## 2. High-level risks and non-goals → how the implementation answers them

| Intent constraint | Implementation answer | Evidence |
| --- | --- | --- |
| Trivy `Status: fixed` must not map to hub `fixed` | Adapter always sets `status_hint: "open"`; Trivy status is kept in `evidence.status`, `source_verdict`, `source_metadata.status` | OS vulnerability test asserts `status_hint: "open"` and `source_verdict: "fixed"`. |
| Secret values must not appear in canonical narrative/evidence | `secretFinding` omits `Match`, `Code`, and `Offset` from title, description, evidence, remediation, and metadata | Test `maps secrets without exposing match or code content` asserts narrative does not contain the fixture secret and evidence lacks `match`/`code`. Raw occurrence provenance still stores the original Trivy payload, consistent with other adapters. |
| License, crypto, and VEX/suppressed findings are out of scope | `parseTrivy` does not import them; counts them in `metadata.summary.skipped` | `maps a Trivy JSON report` asserts `skipped: 1` for the fixture's PASS check; classes are explicitly excluded in `parseTrivy`. |
| No DB migration / no server-side parsing | Parsing lives only in `packages/contracts`; hub imports `parseTrivy` for upload; no schema or ingest-service changes | File ownership matches §4 exactly; all existing tests pass. |
| Native `trivy` stays separate from `sarif:trivy` | New tool key `trivy`; SARIF adapter untouched; docs warn against mixing formats per target/campaign | Detection/parse tests use `trivy`; existing SARIF tests unchanged and passing. |
| Filtered scans need `--partial` | Complete by default; existing CLI/upload partial flags preserved; docs and README call out `--severity`, `--ignore-unfixed`, and `--scanners` filters | Documented in `docs/ingestion.md` and `README.md`; dry-run shows `status: "complete"` for a full fixture scan. |

## 3. Verification commands and results

| Command | Result |
| --- | --- |
| `npm run typecheck` | Passed across hub, CLI, and contracts |
| `npm test` | Passed: contracts 28 tests, CLI 4 tests |
| `npm run test:integration` | Passed: 11 tests (including the Trivy upload test) |
| `npm run build -w @secure-hub/cli` | Passed |
| `node packages/cli/dist/index.js ingest trivy fixtures/trivy/findings.json --target trivy-smoke --dry-run --json` | Passed: `tool: "trivy"`, 4 findings, complete run |

## 4. Known gaps and inherited behavior

- **Filter preservation is caller responsibility.** Trivy JSON does not record whether
  `--severity`, `--ignore-unfixed`, or a subset of scanners was used, so the adapter cannot detect a
  filtered run. This is an explicit low-level non-inference rule (§1) mitigated by documentation and
  the existing `--partial` flag.
- **Reconciliation and idempotency are inherited, not reimplemented.** The adapter supplies stable
  fingerprints and complete/partial run status; the existing ingest service provides upsert and
  not-detected semantics. They are covered by the shared integration lifecycle tests plus the
  adapter identity tests rather than a separate Trivy-specific two-run integration test.
- **Prompt rendering has no dedicated test harness.** The Trivy verification branch is covered by
  code inspection and the documented verification plan; the repository does not currently have
  unit tests for prompt output.
- **Raw provenance can contain secret content.** The canonical fields shown to users and agents omit
  it, but Trivy's original payload is stored in `finding_occurrences.raw` like every other adapter.
