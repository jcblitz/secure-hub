# High-Level Intent: First-Class Trivy Support

**Status:** Proposed — for developer agreement  
**Date:** 2026-12-23  
**Area:** Secure Hub ingestion  
**Requested decision:** Approve native Trivy JSON ingestion as the next supported source tool.

## Summary

Add Trivy as a first-class source in Secure Hub. Teams should be able to run Trivy against a
container image, repository, or filesystem, produce a JSON report, and ingest it directly through
the CLI or the target-screen upload without converting it or losing data. Trivy findings —
vulnerable packages, infrastructure/configuration misconfigurations, and leaked secrets — become
normal stateful hub findings that can be triaged, linked, remediated by agents, and verified on a
later scan.

The generic SARIF adapter already accepts Trivy's SARIF output, but it throws away most of what
Trivy knows. A native adapter gives the hub stable package-level identity and the exact installed
and fixed versions that remediation needs.

## Why Trivy

Trivy is an open-source, widely adopted scanner for the places our current sources do not cover
well:

- **Container images and OS packages** — CVEs in base images, runtime libraries, and system
  packages.
- **Language dependencies** — lockfiles and binaries for npm, pip, Go, Java, Rust, and others.
- **Infrastructure as code / configuration** — Dockerfiles, Terraform, Kubernetes manifests, and
  other config files.
- **Secrets** — credentials accidentally committed to source or images.

Teams already run Trivy in CI because it is fast, offline-friendly, and emits machine-readable
output. Today those teams have nowhere to send the result except a generic SARIF file. Secure Hub is
positioned to be the stateful, remediation-oriented system of record for that output.

## Problem with today's Trivy path

Trivy supports SARIF, so a team can run:

```bash
trivy image --format sarif -o trivy.sarif acme-billing-api:latest
secure-hub ingest sarif trivy.sarif --target acme-billing-api
```

That path is useful, but it loses the specific information that makes supply-chain and configuration
findings actionable:

- The **vulnerable package**, **installed version**, **fixed version**, PURL, package path, and
  Trivy fix status are not preserved as structured fields.
- CVE descriptions, CWE IDs, CVSS vectors/scores, vendor severity, references, and data source are
  flattened or omitted.
- Misconfiguration **resolution** text and the exact cause location are thin.
- Secret findings can lose their rule/category metadata, and the SARIF fallback fingerprint is not
  derived from Trivy's stable vulnerability + package identity.
- Trivy's SARIF tool key becomes `sarif:trivy`, separate from a native `trivy` key, and all
  finding classes share generic SARIF semantics instead of Trivy-specific ones.

The result is weaker agent prompts and weaker verification: an agent fixing a dependency
vulnerability needs to know which package to upgrade and what version fixes it, not just a CVE ID
and a path.

## Opportunity

Native Trivy ingestion would:

1. Give teams a one-command path from a real Trivy report to a hub run:
   `secure-hub ingest trivy trivy.json --target acme-billing-api`.
2. Make repeated scans stateful and useful. A complete Trivy run updates existing findings and
   reconciles ones that disappear; a clean run still creates a complete run so previously reported
   findings are marked `not detected`.
3. Preserve the evidence an agent needs to remediate: package, installed version, fixed version,
   PURL, CVE/CWE/CVSS, misconfiguration resolution, and the exact file/line of a config or secret
   finding.
4. Extend hub coverage from source audits, pentests, and SaaS exports to container, dependency,
   IaC, and secret scanning — a materially broader security posture.
5. Keep the architecture consistent: parsing stays in the shared contracts package, the server
   continues to accept only the canonical envelope, and no database migration is required.

## Goals

A developer should be able to agree that this intent is met when:

- `secure-hub ingest trivy <report.json>` (including stdin) ingests Trivy's native JSON format.
- The target-screen **Import findings** flow recognizes a Trivy JSON report alongside the existing
  supported formats.
- Vulnerabilities, misconfigurations, and secrets are all mapped into canonical findings with
  severity, status, location, evidence, remediation, CWE (where present), and stable fingerprints.
- Re-ingesting the same report updates the same findings instead of duplicating them; reordering
  results or findings does not change identity.
- A complete clean Trivy scan reconciles missing Trivy findings; a filtered or incomplete scan can
  be marked `--partial` / "partial" using the existing mechanism.
- Finding detail and agent prompts show the Trivy-specific evidence; the verification prompt tells
  an agent to rerun Trivy and confirm the finding is absent.
- All existing source tools, the generic SARIF path, API routes, and DB schema are unaffected.
- The mapping is documented, covered by a fixture and unit/integration tests, and the repository's
  typecheck, tests, and CLI build pass.

## Non-goals

- **Running Trivy for the user.** The hub does not shell out to Trivy or manage its database. Trivy
  runs in the team's CI/environment and produces a report.
- **License and cryptographic findings.** Trivy licenses are policy/license information rather than
  security findings; crypto findings are new and rare. Both are out of scope for this change.
- **VEX / `.trivyignore` suppressed findings.** `ExperimentalModifiedFindings` is not imported in
  this version. A suppressed finding will not be created with an `ignored` status; this can be a
  follow-up.
- **Replacing the SARIF adapter.** Trivy SARIF continues to work as `sarif:trivy`. Native JSON
  ingestion uses the distinct `trivy` tool key.
- **Adopting Trivy's fix status as hub triage status.** Trivy's `Status: fixed` means a fix exists
  upstream, not that the target has been fixed. Trivy runs must not mark hub findings `fixed`.
- **Kubernetes/cloud scans or registry webhooks.** This intent covers JSON reports from the standard
  image/filesystem/repository scans.

## Users and scenarios

- **CI owner:** runs `trivy image --format json -o trivy.json ...` in CI, then calls
  `secure-hub ingest trivy trivy.json --target ... --source-ref ...`. Re-runs keep findings current.
- **Security engineer:** runs Trivy locally, uploads the JSON on the target page, and reviews the
  resulting run and findings.
- **Remediation agent:** reads a dependency finding, sees `PkgName`, `InstalledVersion`, and
  `FixedVersion`, upgrades the package, and records evidence.
- **Verification agent:** reruns Trivy with the same scan scope and confirms the finding is absent
  from a complete JSON report.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep using generic SARIF only | Already works, but loses package/fix-version structure, misconfiguration resolution, secret metadata, and Trivy-native identity. Agents get less actionable findings. |
| Ask teams to convert Trivy JSON to the canonical envelope themselves | Adds friction and drift; every team reimplements the same mapping. The hub already owns adapters for Aikido, ARTEX, and SARIF. |
| Run Trivy inside the hub | Expands the hub's trust boundary, requires Trivy/database updates and image access, and duplicates what CI already does. |
| Import only vulnerabilities | Misses misconfigurations and secrets, which are part of the same Trivy run and the same team workflow. |

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| A scan filtered with `--severity`, `--ignore-unfixed`, or a subset of `--scanners` is treated as complete and marks omitted findings `not detected`. | Document clearly that filtered scans should use `--partial` / the upload partial checkbox. Keep complete as the default so clean full scans reconcile. |
| Native `trivy` and `sarif:trivy` findings are separate rows if a team mixes formats. | Document that a target should use one Trivy format per campaign; probable-duplicate links can still connect them. |
| Trivy's `Status: fixed` is confused with hub `fixed`. | Adapter always sets `status_hint: open`; fix availability is stored as evidence/source metadata only. |
| Secret values leak into prompts or UI. | Do not copy Trivy's `Match` or code lines into canonical title/description/evidence; keep only rule/category/location. Raw provenance behavior remains the same as every other adapter. |
| Finding identity changes across scans. | Use Trivy's VulnerabilityID + package + target (plus PkgPath when present); misconfig/secret fingerprints anchor on rule ID + target + line. Re-scans of the same artifact are stable. |
| Schema change burden. | No database migration; canonical envelope already supports all required fields. |

## Decision requested

Approve adding a native `trivy` adapter and its CLI/upload/prompt/docs integration as scoped above.
The detailed design and implementation plan are in
[`low-level-intent.md`](./low-level-intent.md).
