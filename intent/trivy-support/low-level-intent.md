# Low-Level Intent: Native Trivy JSON Support

**Parent intent:** [`high-level-intent.md`](./high-level-intent.md)  
**Date:** 2026-12-23  
**Status:** Proposed implementation design

This document translates the high-level intent into the concrete behavior and file changes an
implementation agent should deliver. It follows the existing adapter pattern used by Aikido, ARTEX,
and SARIF: shared parsing lives in `packages/contracts`, the CLI and hub upload call the adapter,
and the server accepts only the canonical envelope.

## 1. Scope and invariants

- Add one new tool key: `trivy`. No database migration and no ingestion-service changes.
- Accept Trivy JSON (`SchemaVersion` >= 2) from `trivy image`, `trivy fs`, and `trivy repo` scans.
  A report may contain any mix of `Vulnerabilities`, `Misconfigurations`, and `Secrets`.
- Trivy sets `status_hint` to `open` and `verification_hint` to `not_assessed` for every imported
  finding. Trivy's own `Status` field (`fixed`, `affected`, `will_not_fix`, etc.) describes fix
  availability, not hub triage, and must be preserved only as evidence/metadata.
- A valid report with zero findings (including omitted or empty `Results`) is a complete run. This
  is required so a clean re-scan reconciles previously reported Trivy findings.
- Filtered scans are indistinguishable from complete scans in Trivy JSON. Document that
  `--severity`, `--ignore-unfixed`, `--scanners` subsets, etc. should use `--partial` / partial
  upload. Do not try to infer filters.
- Never copy secret values into canonical display fields: omit Trivy secret `Match`, `Code`, and
  `Offset` from title/description/evidence/remediation. The raw occurrence remains provenance as
  with every other adapter.
- Existing SARIF behavior is untouched. Trivy SARIF remains `sarif:trivy` and is a separate tool key
  from native `trivy`.

## 2. Entry points (doors)

| Door | Contract |
| --- | --- |
| `parseTrivy(data, options?)` in `packages/contracts/src/adapters/trivy.ts` | Accept a Trivy JSON report object and return an `AdapterResult` with `tool: "trivy"`, stable finding fingerprints, mapped findings, run status, and report metadata. |
| `detectShape(data)` | Return `"trivy"` for a Trivy JSON report, including clean reports with no `Results`; never misclassify SARIF, canonical, Aikido, ARTEX, or audit output. |
| `parseAuto(data, options?)` | Dispatch `"trivy"` to `parseTrivy`. |
| CLI `secure-hub ingest trivy <file...>` | Read one or more Trivy JSON reports (or `-` for stdin), adapt them, and submit the existing canonical envelope. Inherits target/campaign/partial/dry-run options. |
| Target-screen upload | Recognize a Trivy JSON file as a primary findings file and import it through the existing upload pipeline. |
| Verification prompt | Add a `tool === "trivy"` plan telling an agent how to re-run Trivy and what to confirm. |

## 3. Adapter design

### 3.1 Input shape

```ts
interface TrivyReport {
  SchemaVersion?: number;          // require >= 2
  CreatedAt?: string;
  ArtifactName?: string;
  ArtifactType?: string;           // container_image | filesystem | repository | vm | ...
  ArtifactID?: string;
  ReportID?: string;
  Trivy?: { Version?: string; Server?: Record<string, unknown> };
  Metadata?: {
    RepoURL?: string;
    Commit?: string;
    RepoTags?: string[];
    ImageID?: string;
    OS?: { Family?: string; Name?: string };
    [key: string]: unknown;
  };
  Results?: Array<{
    Target?: string;
    Class?: string;                // os-pkgs | lang-pkgs | config | secret | license | crypto | ...
    Type?: string;                 // alpine | npm | dockerfile | terraform | ...
    Vulnerabilities?: TrivyVulnerability[];
    Misconfigurations?: TrivyMisconfiguration[];
    Secrets?: TrivySecret[];
    Licenses?: unknown[];
    CryptoFindings?: unknown[];
    [key: string]: unknown;
  }>;
}
```

Reject with a clear error when:

- input is not an object;
- `SchemaVersion` is missing or less than 2 (v1 reports are not supported);
- `Results` exists but is not an array.

Accept and return zero findings when `Results` is missing or empty with `SchemaVersion >= 2`.

### 3.2 Result-level fields

- `tool`: `"trivy"`.
- `toolVersion`: `Trivy.Version` when present, otherwise `options.toolVersion`.
- `sourceRef`: `options.sourceRef` when given, otherwise `Metadata.Commit` when present.
- `runStatus`: `options.partial ? "partial" : "complete"`.
- `notDetectedFingerprints`: `[]`.
- `metadata`:
  ```json
  {
    "format": "trivy",
    "schema_version": 2,
    "artifact_name": "acme-billing-api:latest",
    "artifact_type": "container_image",
    "artifact_id": "...",
    "report_id": "...",
    "created_at": "...",
    "trivy_version": "...",
    "repo_url": "...",
    "commit": "...",
    "summary": {
      "vulnerabilities": 2,
      "misconfigurations": 1,
      "secrets": 1,
      "skipped": 0
    }
  }
  ```
  Omit absent fields.

### 3.3 Vulnerability mapping (`Results[].Vulnerabilities[]`)

Trivy guarantees `VulnerabilityID`, `PkgName`, `InstalledVersion`, and `Severity` are populated;
other fields may be absent.

| Trivy | Canonical |
| --- | --- |
| `VulnerabilityID`, `PkgName`, `PkgPath`, result `Target` | Composite fingerprint and `source_id` (see below) |
| `Title` | `title`; fallback `${VulnerabilityID} in ${PkgName}` |
| `Description` | `description` |
| `CweIDs` | `cwe` |
| `Severity` (`CRITICAL`…`UNKNOWN`) | `severity` via `normalizeSeverity` (`UNKNOWN` → `info`) |
| — | `category: "vulnerability"`, `status_hint: "open"`, `verification_hint: "not_assessed"` |
| result `Target`, result `Class` | `location`: `source` file when class is not `os-pkgs`; `asset` when `os-pkgs` (description includes `PkgName@InstalledVersion`) |
| `ArtifactName`, `ArtifactType`, package | `assets`: artifact as `other` with label `ArtifactType`, package as `other` with label `package` |
| `FixedVersion`, `InstalledVersion`, `PkgName`, `Status` | `remediation`: upgrade strategy naming installed → fixed version when available; otherwise state that no fix is available. Keep `installed_version`, `fixed_version`, `package`, `status`. |
| `PkgID`, `PkgPath`, `PkgIdentifier.PURL/UID`, `Status`, `SeveritySource`, `PrimaryURL`, `DataSource`, `CVSS`, `VendorSeverity`, `References`, `PublishedDate`, `LastModifiedDate`, `Layer`, result/artifact metadata | `evidence` and `severity_detail` (structured, omit undefined fields) |
| `VulnerabilityID`, `PkgName`, `InstalledVersion`, `FixedVersion`, `Status`, `PkgIdentifier.PURL` | `source_metadata` |
| full item | `raw` |

Fingerprint:

```text
trivy:vulnerability:<normalized VulnerabilityID>:<normalized PkgName>:<normalized PkgPath>:<normalized Target>
```

Normalize each component with the existing identity helpers (`normalizeText`, and `normalizePath`
for paths). Exclude versions, `PkgID`, PURL, `PkgIdentifier.UID`, CVSS, and timestamps from identity
because they change across scans or package upgrades.

### 3.4 Misconfiguration mapping (`Results[].Misconfigurations[]`)

Skip entries whose `Status` is `PASS`. Map `Status: FAIL` and missing status to `status_hint: open`;
map `Status: EXCEPTION` to `status_hint: ignored`.

| Trivy | Canonical |
| --- | --- |
| `ID`, `AVDID`, `Target`, `CauseMetadata.StartLine` | Composite fingerprint and `source_id` |
| `Title` | `title`; fallback `Message`, then `ID` |
| `Description` | `description`; fallback `Message` |
| `ID` / `AVDID` | `category` (prefer `ID`, fallback `AVDID`, then `"misconfiguration"`) |
| `Severity` | `severity` via `normalizeSeverity` |
| `Target` + `CauseMetadata.StartLine` | `location`: `{ kind: "source", file: Target, line: StartLine, description: title }` |
| `Resolution` | `remediation.strategy`; keep resolution and policy metadata |
| `ID`, `AVDID`, `Type`, `Title`, `Message`, `Namespace`, `Query`, `Resolution`, `PrimaryURL`, `References`, `Status`, `CauseMetadata` (lines, code, occurrences, resource/provider/service), `Layer`, result/artifact metadata | `evidence` |
| `ID`, `AVDID`, `Namespace`, `Type`, `Status`, `Target` | `source_metadata` |
| full item | `raw` |

Fingerprint:

```text
trivy:misconfiguration:<normalized AVDID or ID>:<normalized Target>:<StartLine or "">
```

### 3.5 Secret mapping (`Results[].Secrets[]`)

| Trivy | Canonical |
| --- | --- |
| `RuleID`, `Target`, `StartLine` | Composite fingerprint and `source_id` |
| `Title` | `title`; fallback `RuleID`, then `"Secret detected"` |
| `RuleID`, `Category`, `Target`, `StartLine` | `description`, e.g. `Secret detected in <Target> at line <StartLine> (<Category/RuleID>). Rotate the credential and remove it from source control.` |
| `Category` | `category`; fallback `RuleID`, then `"secret"` |
| `Severity` | `severity` via `normalizeSeverity` |
| `Target` + `StartLine` | `location`: `{ kind: "source", file: Target, line: StartLine, description: title }` |
| — | `status_hint: "open"`, `verification_hint: "not_assessed"` |
| `RuleID`, `Category`, `Title`, `StartLine`, `EndLine`, result/artifact metadata | `evidence` — **exclude `Match`, `Code`, and `Offset`** |
| generic rotation guidance | `remediation.strategy` |
| `RuleID`, `Category`, `Title`, `Target`, `StartLine` | `source_metadata` |
| full item | `raw` |

Fingerprint:

```text
trivy:secret:<normalized RuleID>:<normalized Target>:<StartLine or "">
```

`Match` and code lines must not appear in any canonical narrative/evidence field. The fixture must
use a masked value, and tests must assert the canonical finding does not expose it.

### 3.6 Ignored classes and entries

- `Licenses`, `CryptoFindings`, `Packages`, `CryptoAssets`, and `ExperimentalModifiedFindings` are not
  imported. Count skipped items in `metadata.summary.skipped` where practical.
- `Misconfigurations` with `Status: PASS` are skipped (not findings).
- No `not_detected_fingerprints` are emitted; reconciliation uses the existing complete-run
  semantics on the `trivy` tool key.

### 3.7 Detection

Add `looksLikeTrivyReport` logic to `detect.ts` and `"trivy"` to `DetectedShape`. A Trivy report is
a root object with numeric `SchemaVersion >= 2` and at least one Trivy artifact key (`ArtifactName`,
`ArtifactType`, `Results`, `Metadata`, `Trivy`, `CreatedAt`, or `ReportID`). It has no lowercase
`version`/`runs` (SARIF), no `findings`/`target`/`run` (canonical/audit), and no `issues`/`items`
Aikido wrapper. Detect before the fallback `unknown` and include `"trivy"` in `parseAuto` and its
error message.

## 4. File ownership and change map

| Path | Change |
| --- | --- |
| `packages/contracts/src/adapters/trivy.ts` | **Add.** Implement `parseTrivy`, mapping helpers, `trivyAdapter`. |
| `packages/contracts/src/adapters/detect.ts` | Add detection, dispatch in `parseAuto`, update error text. |
| `packages/contracts/src/adapters/types.ts` | Add `"trivy"` to `DetectedShape`. |
| `packages/contracts/src/index.ts` | Export the Trivy adapter. |
| `packages/contracts/src/enums.ts` | Add `"trivy"` to `KNOWN_TOOLS`. |
| `packages/contracts/test/adapters.test.ts` | Add Trivy fixture, mapping, identity, detection, clean-run and secret-redaction tests. |
| `fixtures/trivy/findings.json` | **Add.** Realistic Trivy JSON report with vulnerabilities, misconfiguration, and secret. |
| `packages/cli/src/ingest.ts` | Add `ingestTrivyFiles(files, options)` using `parseTrivy`. |
| `packages/cli/src/commands/ingest.ts` | Add `trivy` subcommand under `ingest`. |
| `apps/hub/src/lib/ingest/upload.ts` | Import `parseTrivy`; recognize Trivy JSON as primary (rank 2); update error messages. |
| `apps/hub/src/lib/findings/prompt.ts` | Add Trivy verification plan. |
| `apps/hub/src/components/import-findings.tsx` | Mention Trivy in upload copy. |
| `apps/hub/src/app/(main)/settings/page.tsx` | Add Trivy CLI example next to Aikido/ARTEX. |
| `apps/hub/test/integration/ingest.test.ts` | Add target-upload import test for the Trivy fixture. |
| `docs/ingestion.md` | Document upload support, Trivy adapter mapping, identity, run semantics, caveats, native vs SARIF. |
| `docs/agent-workflow.md` | Add Trivy to the verification-plan list. |
| `README.md` | Mention Trivy in supported sources/ingestion/identity/UI sections. |

Do not touch `apps/hub/src/lib/ingest/service.ts`, DB schema/migrations, or existing adapters.

## 5. Execution plan

### Phase 1 — Contracts adapter and fixture

1. Add `fixtures/trivy/findings.json` with `SchemaVersion: 2`, artifact metadata, and at least:
   - one OS-package vulnerability with `FixedVersion` and CWE/CVSS;
   - one language-package vulnerability (from a lockfile target);
   - one `Status: FAIL` misconfiguration with `CauseMetadata.StartLine` and `Resolution`;
   - one secret finding with a masked `Match` and code lines;
   - optionally one `Status: PASS` misconfiguration to prove it is skipped.
2. Implement `trivy.ts` per §3.
3. Wire detection and exports.
4. Add unit tests covering:
   - tool/version/sourceRef and findings count/mappings;
   - exact or prefixed fingerprints and stable fingerprints across result/finding reordering;
   - severity normalization (`UNKNOWN` → `info`);
   - vulnerability remediation names installed/fixed versions;
   - misconfiguration location + resolution + PASS skipping;
   - secret finding omits `Match` from narrative/evidence;
   - clean report (`Results: []` and missing `Results`) → complete run with zero findings;
   - `SchemaVersion` 1 rejected with a clear error;
   - `detectShape` and `parseAuto` return `trivy`;
   - canonical/SARIF/Aikido/ARTEX detection remains unchanged.
5. Run `npm test -w @secure-hub/contracts` and `npm run typecheck -w @secure-hub/contracts`.

### Phase 2 — CLI, upload, prompts, UI, docs

1. Add CLI subcommand and `ingestTrivyFiles`.
2. Add hub upload recognition and error-message updates.
3. Add Trivy verification plan, upload copy, and settings example.
4. Add the Trivy integration upload test.
5. Update the three docs.

### Phase 3 — Verification

Run and report:

```bash
npm run typecheck
npm test
npm run build -w @secure-hub/cli
node packages/cli/dist/index.js ingest trivy fixtures/trivy/findings.json \
  --target trivy-smoke --dry-run --json
```

If Postgres is available (`TEST_DATABASE_URL` or localhost:5432 per repo README), also run
`npm run test:integration` and report whether it passed.

## 6. Acceptance criteria

- Every Phase 1 test asserts the mapping and identity rules above.
- `detectShape` never misclassifies an existing supported format, and clean Trivy reports are
  recognized.
- `secure-hub ingest trivy` dry-run on the fixture prints a valid envelope with `tool: "trivy"` and
  the expected finding count.
- Uploading the fixture from the target screen creates a `trivy` run with the expected findings.
- Trivy's `Status: fixed` is stored as evidence/metadata and never produces `status_hint: "fixed"`.
- Secret `Match`/code content is absent from canonical narrative/evidence fields.
- Existing tests, typecheck, and CLI build pass with no regressions.
- Documentation matches actual behavior and calls out filtered scans → partial, native vs
  `sarif:trivy`, and ignored license/crypto/suppressed findings.
