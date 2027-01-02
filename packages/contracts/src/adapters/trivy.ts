import type { CanonicalFindingInput } from "../schemas";
import { normalizeSeverity } from "../enums";
import { normalizePath, normalizeText } from "../identity";
import { normalizeAdvisoryIds, normalizeCweIds } from "../weakness";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asArray, asRecord, dedupeFindings, numberValue, str, strList } from "./common";

interface ReportContext {
  artifactName?: string;
  artifactType?: string;
  artifactId?: string;
  reportId?: string;
  createdAt?: string;
  trivyVersion?: string;
  repoUrl?: string;
  commit?: string;
}

function defined(record: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(record).filter(([, value]) => value !== undefined));
}

function listOrUndefined(value: unknown): string[] | undefined {
  const list = strList(value);
  return list.length ? list : undefined;
}

function positiveInt(value: unknown): number | undefined {
  const n = numberValue(value);
  if (n === undefined || n <= 0) return undefined;
  return Math.trunc(n);
}

function reportContext(root: Record<string, unknown>): ReportContext {
  const metadata = asRecord(root.Metadata) ?? {};
  const trivy = asRecord(root.Trivy) ?? {};
  return {
    artifactName: str(root.ArtifactName),
    artifactType: str(root.ArtifactType),
    artifactId: str(root.ArtifactID),
    reportId: str(root.ReportID),
    createdAt: str(root.CreatedAt),
    trivyVersion: str(trivy.Version),
    repoUrl: str(metadata.RepoURL),
    commit: str(metadata.Commit),
  };
}

function artifactEvidence(context: ReportContext): Record<string, unknown> {
  return {
    artifact_name: context.artifactName,
    artifact_type: context.artifactType,
    repo_url: context.repoUrl,
    commit: context.commit,
  };
}

function artifactAssets(context: ReportContext): CanonicalFindingInput["assets"] {
  if (!context.artifactName) return undefined;
  return [
    {
      kind: "other",
      value: context.artifactName,
      label: context.artifactType ?? "artifact",
    },
  ];
}

function vulnerabilityFinding(
  item: Record<string, unknown>,
  result: Record<string, unknown>,
  context: ReportContext,
): CanonicalFindingInput | undefined {
  const vulnerabilityId = str(item.VulnerabilityID);
  const pkgName = str(item.PkgName);
  const installed = str(item.InstalledVersion);
  if (!vulnerabilityId || !pkgName) return undefined;

  const target = str(result.Target) ?? "";
  const resultClass = str(result.Class);
  const resultType = str(result.Type);
  const pkgPath = str(item.PkgPath);
  const pkgIdentifier = asRecord(item.PkgIdentifier) ?? {};
  const fixed = str(item.FixedVersion);
  const status = str(item.Status);
  const pkgDescription = `${pkgName}${installed ? `@${installed}` : ""}`;
  const fingerprint = `trivy:vulnerability:${normalizeText(vulnerabilityId)}:${normalizeText(pkgName)}:${normalizePath(pkgPath ?? "")}:${normalizeText(target)}`;

  const location =
    resultClass === "os-pkgs"
      ? target || context.artifactName
        ? {
            kind: "asset" as const,
            asset: target || context.artifactName,
            description: pkgDescription,
          }
        : undefined
      : target
        ? { kind: "source" as const, file: target, description: pkgDescription }
        : undefined;

  const assets = artifactAssets(context) ?? [];
  assets.push({ kind: "other", value: pkgDescription, label: "package" });

  const remediationStrategy = fixed
    ? `Upgrade ${pkgName}${installed ? ` from ${installed}` : ""} to a fixed version: ${fixed}.`
    : `No fixed version is available for ${pkgName}${installed ? `@${installed}` : ""}; track ${vulnerabilityId} and apply a fix when released.`;

  return {
    source_id: fingerprint,
    source_fingerprint: fingerprint,
    title: str(item.Title) ?? `${vulnerabilityId} in ${pkgName}`,
    description: str(item.Description) ?? "",
    category: "vulnerability",
    cwe: normalizeCweIds(strList(item.CweIDs)),
    advisory_ids: normalizeAdvisoryIds([vulnerabilityId]),
    rule_id: vulnerabilityId,
    fix: defined({
      available: Boolean(fixed),
      versions: fixed ? [fixed] : undefined,
      package: pkgName,
      purl: str(pkgIdentifier.PURL),
      notes: fixed ? undefined : "No fixed version reported",
    }),
    severity: normalizeSeverity(str(item.Severity)),
    status_hint: "open",
    verification_hint: "not_assessed",
    location,
    assets: assets.length ? assets : undefined,
    evidence: defined({
      vulnerability_id: vulnerabilityId,
      pkg_id: str(item.PkgID),
      pkg_name: pkgName,
      pkg_path: pkgPath,
      installed_version: installed,
      fixed_version: fixed,
      status,
      severity_source: str(item.SeveritySource),
      primary_url: str(item.PrimaryURL),
      data_source: asRecord(item.DataSource) ?? undefined,
      cvss: asRecord(item.CVSS) ?? undefined,
      vendor_severity: asRecord(item.VendorSeverity) ?? undefined,
      references: listOrUndefined(item.References),
      published_date: str(item.PublishedDate),
      last_modified_date: str(item.LastModifiedDate),
      layer: asRecord(item.Layer) ?? undefined,
      purl: str(pkgIdentifier.PURL),
      uid: str(pkgIdentifier.UID),
      target: target || undefined,
      class: resultClass,
      result_type: resultType,
      ...artifactEvidence(context),
    }),
    remediation: defined({
      strategy: remediationStrategy,
      package: pkgName,
      installed_version: installed,
      fixed_version: fixed,
      status,
    }),
    severity_detail: defined({
      severity: str(item.Severity),
      cvss: asRecord(item.CVSS) ?? undefined,
      vendor_severity: asRecord(item.VendorSeverity) ?? undefined,
      severity_source: str(item.SeveritySource),
    }),
    source_verdict: status,
    source_metadata: defined({
      vulnerability_id: vulnerabilityId,
      package: pkgName,
      pkg_id: str(item.PkgID),
      installed_version: installed,
      fixed_version: fixed,
      status,
      purl: str(pkgIdentifier.PURL),
      target: target || undefined,
    }),
    raw: item,
  };
}

function misconfigurationFinding(
  item: Record<string, unknown>,
  result: Record<string, unknown>,
  context: ReportContext,
): { finding?: CanonicalFindingInput; skipped: boolean } {
  const rawStatus = str(item.Status);
  const normalizedStatus = normalizeText(rawStatus);
  if (normalizedStatus === "pass") return { skipped: true };

  const id = str(item.ID);
  const avdId = str(item.AVDID);
  const title = str(item.Title) ?? str(item.Message) ?? id ?? "Misconfiguration";
  const target = str(result.Target) ?? "";
  const resultClass = str(result.Class);
  const resultType = str(result.Type);
  const cause = asRecord(item.CauseMetadata) ?? {};
  const startLine = positiveInt(cause.StartLine);
  const endLine = positiveInt(cause.EndLine);
  const identity = avdId ?? id ?? "";
  const fingerprint = `trivy:misconfiguration:${normalizeText(identity)}:${normalizeText(target)}:${startLine ?? ""}`;
  const resolution = str(item.Resolution);

  const location =
    target || startLine
      ? {
          kind: "source" as const,
          file: target || undefined,
          line: startLine,
          description: title,
        }
      : undefined;

  return {
    skipped: false,
    finding: {
      source_id: fingerprint,
      source_fingerprint: fingerprint,
      title,
      description: str(item.Description) ?? str(item.Message) ?? "",
      category: id ?? avdId ?? "misconfiguration",
      rule_id: avdId ?? id,
      severity: normalizeSeverity(str(item.Severity)),
      status_hint: normalizedStatus === "exception" ? "ignored" : "open",
      verification_hint: "not_assessed",
      location,
      assets: artifactAssets(context),
      evidence: defined({
        id,
        avd_id: avdId,
        misconfig_type: str(item.Type),
        title: str(item.Title),
        message: str(item.Message),
        namespace: str(item.Namespace),
        query: str(item.Query),
        resolution,
        primary_url: str(item.PrimaryURL),
        references: listOrUndefined(item.References),
        status: rawStatus,
        start_line: startLine,
        end_line: endLine,
        code: asRecord(cause.Code) ?? undefined,
        occurrences: asArray(cause.Occurrences).length ? cause.Occurrences : undefined,
        resource: str(cause.Resource),
        provider: str(cause.Provider),
        service: str(cause.Service),
        layer: asRecord(item.Layer) ?? undefined,
        target: target || undefined,
        class: resultClass,
        result_type: resultType,
        ...artifactEvidence(context),
      }),
      remediation: defined({
        strategy: resolution ?? "Apply the configuration fix described by the policy.",
        resolution,
        namespace: str(item.Namespace),
        primary_url: str(item.PrimaryURL),
      }),
      source_verdict: rawStatus,
      source_metadata: defined({
        id,
        avd_id: avdId,
        namespace: str(item.Namespace),
        misconfig_type: str(item.Type),
        status: rawStatus,
        target: target || undefined,
      }),
      raw: item,
    },
  };
}

function secretFinding(
  item: Record<string, unknown>,
  result: Record<string, unknown>,
  context: ReportContext,
): CanonicalFindingInput {
  const ruleId = str(item.RuleID);
  const category = str(item.Category);
  const title = str(item.Title) ?? ruleId ?? "Secret detected";
  const target = str(result.Target) ?? "";
  const resultClass = str(result.Class);
  const resultType = str(result.Type);
  const startLine = positiveInt(item.StartLine);
  const endLine = positiveInt(item.EndLine);
  const fingerprint = `trivy:secret:${normalizeText(ruleId)}:${normalizeText(target)}:${startLine ?? ""}`;
  const rule = category && ruleId ? `${category}/${ruleId}` : (category ?? ruleId);
  const description = `Secret detected${target ? ` in ${target}` : ""}${startLine ? ` at line ${startLine}` : ""}${rule ? ` (${rule})` : ""}. Rotate the credential and remove it from source control.`;
  const location =
    target || startLine
      ? {
          kind: "source" as const,
          file: target || undefined,
          line: startLine,
          description: title,
        }
      : undefined;

  return {
    source_id: fingerprint,
    source_fingerprint: fingerprint,
    title,
    description,
    category: category ?? ruleId ?? "secret",
    rule_id: ruleId,
    severity: normalizeSeverity(str(item.Severity)),
    status_hint: "open",
    verification_hint: "not_assessed",
    location,
    assets: artifactAssets(context),
    evidence: defined({
      rule_id: ruleId,
      category,
      title: str(item.Title),
      start_line: startLine,
      end_line: endLine,
      target: target || undefined,
      class: resultClass,
      result_type: resultType,
      ...artifactEvidence(context),
    }),
    remediation: {
      strategy:
        "Rotate the exposed credential, remove it from the repository, and purge it from history if it was committed.",
    },
    source_metadata: defined({
      rule_id: ruleId,
      category,
      title: str(item.Title),
      target: target || undefined,
      start_line: startLine,
    }),
    raw: item,
  };
}

export function parseTrivy(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const root = asRecord(data);
  if (!root) throw new Error("Trivy input must be a JSON report object");

  const schemaVersion = numberValue(root.SchemaVersion);
  if (schemaVersion === undefined || schemaVersion < 2) {
    throw new Error("Unsupported Trivy report: expected SchemaVersion >= 2 (Trivy JSON schema v2 or newer)");
  }

  let results: unknown[] = [];
  if ("Results" in root && root.Results !== undefined) {
    if (!Array.isArray(root.Results)) throw new Error("Trivy report Results must be an array");
    results = root.Results;
  }

  const context = reportContext(root);
  const findings: CanonicalFindingInput[] = [];
  let vulnerabilities = 0;
  let misconfigurations = 0;
  let secrets = 0;
  let skipped = 0;

  for (const rawResult of results) {
    const result = asRecord(rawResult);
    if (!result) continue;

    skipped += asArray(result.Licenses).length;
    skipped += asArray(result.CryptoFindings).length;
    skipped += asArray(result.CryptoAssets).length;
    skipped += asArray(result.ExperimentalModifiedFindings).length;

    for (const rawVulnerability of asArray(result.Vulnerabilities)) {
      const item = asRecord(rawVulnerability);
      if (!item) continue;
      const finding = vulnerabilityFinding(item, result, context);
      if (finding) {
        findings.push(finding);
        vulnerabilities++;
      }
    }

    for (const rawMisconfiguration of asArray(result.Misconfigurations)) {
      const item = asRecord(rawMisconfiguration);
      if (!item) continue;
      const mapped = misconfigurationFinding(item, result, context);
      if (mapped.skipped) {
        skipped++;
        continue;
      }
      if (mapped.finding) {
        findings.push(mapped.finding);
        misconfigurations++;
      }
    }

    for (const rawSecret of asArray(result.Secrets)) {
      const item = asRecord(rawSecret);
      if (!item) continue;
      findings.push(secretFinding(item, result, context));
      secrets++;
    }
  }

  return {
    tool: "trivy",
    toolVersion: context.trivyVersion ?? options.toolVersion,
    sourceRef: options.sourceRef ?? context.commit,
    runStatus: options.partial ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: [],
    metadata: defined({
      format: "trivy",
      schema_version: schemaVersion,
      artifact_name: context.artifactName,
      artifact_type: context.artifactType,
      artifact_id: context.artifactId,
      report_id: context.reportId,
      created_at: context.createdAt,
      trivy_version: context.trivyVersion,
      repo_url: context.repoUrl,
      commit: context.commit,
      summary: {
        vulnerabilities,
        misconfigurations,
        secrets,
        skipped,
      },
    }),
  };
}

export const trivyAdapter: ToolAdapter = {
  id: "trivy",
  parse: parseTrivy,
};
