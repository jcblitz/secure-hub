## Git commit message

```
Added support for Trivy findings

Ingest Trivy native JSON reports (`trivy --format json`) through the CLI,
target-screen upload, and auto-detection.

- Map Trivy vulnerabilities, misconfigurations, and secrets into canonical
  findings, preserving package versions, PURL, CVSS, remediation, and
  config/secret locations.
- Use stable Trivy fingerprinting for vulnerabilities, misconfigurations,
  and secrets; skip passing misconfigurations and map exceptions to ignored.
- Add `secure-hub ingest trivy <files>` command and Trivy verification
  prompt plan.
- Reconcile missing Trivy findings by default with `--partial` support for
  filtered scans.
- Document Trivy ingestion in README and docs, and add adapter tests,
  fixture report, and integration test.
```

## GitHub PR message

```markdown
## Summary

Adds first-class support for ingesting Trivy native JSON reports into Secure Hub, covering container image, filesystem, and repository scans.

Previously Trivy output could only be ingested as generic SARIF (`sarif:trivy`), which discarded package versions, fix information, misconfiguration resolution, and secret metadata. This change introduces a dedicated `trivy` adapter and tool key.

## Changes

- **Contracts**
  - New `parseTrivy` adapter mapping vulnerabilities, misconfigurations, and secrets to canonical findings.
  - Captures vulnerable package name, installed/fixed versions, PURL, CVSS, references, data source, fix status, config resolution, and secret rule/category metadata.
  - Stable identity fingerprints:
    - Vulnerabilities: `VulnerabilityID` + package + package path + target
    - Misconfigurations: `AVDID`/`ID` + target + start line
    - Secrets: `RuleID` + target + start line
  - Skips passing misconfigurations, maps exceptions to `ignored`, and treats reports as complete runs by default.
  - Auto-detection of Trivy reports via `SchemaVersion >= 2` and report metadata; added `trivy` to known tools.

- **CLI**
  - New `secure-hub ingest trivy <file...>` command.

- **Hub**
  - Target-screen upload accepts Trivy JSON reports.
  - Added Trivy-specific verification prompt plan and Settings command example.
  - Updated upload error messages for Trivy support.

- **Docs & tests**
  - Documented Trivy ingestion and mappings in `README.md`, `docs/ingestion.md`, and `docs/agent-workflow.md`.
  - Added adapter unit tests, a Trivy fixture report, and an integration test for target uploads.

## Behavior notes

- Uses the separate `trivy` tool key; existing `sarif:trivy` imports remain unchanged.
- Trivy's `Status` field describes fix availability and does not map to hub triage status; imported findings start `open` / `not_assessed`.
- Use `--partial` when scans are filtered with `--severity`, `--ignore-unfixed`, or a subset of `--scanners`.
- Licenses, cryptographic findings, and `.trivyignore`/VEX suppressions are not imported in this version.

## Testing

- `npm test -w @secure-hub/contracts` — 28 tests passed
- Added integration coverage for importing a Trivy report through the target upload path.
```
