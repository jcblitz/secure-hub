import type { CanonicalFindingInput } from "../schemas";
import { normalizeSeverity, type FindingStatus, type Severity } from "../enums";
import { normalizeText, sha256Hex } from "../identity";
import { normalizeAdvisoryIds, normalizeCweIds } from "../weakness";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asRecord, dedupeFindings, numberValue, str, strList } from "./common";

const STATUS_MAP: Record<string, FindingStatus> = {
  open: "open",
  new: "open",
  pending: "open",
  detected: "open",
  confirmed: "confirmed",
  in_progress: "in_progress",
  fixing: "in_progress",
  fixed: "fixed",
  resolved: "resolved",
  closed: "resolved",
  closed_as_fixed: "fixed",
  false_positive: "false_positive",
  falsepositive: "false_positive",
  not_an_issue: "false_positive",
  ignored: "ignored",
  snoozed: "ignored",
  snooze: "ignored",
  risk_accepted: "risk_accepted",
  accepted: "risk_accepted",
  accepted_risk: "risk_accepted",
  duplicate: "duplicate",
};

function aikidoStatus(item: Record<string, unknown>): FindingStatus {
  const raw = normalizeText(str(item.status)).replace(/[\s-]+/g, "_");
  let status = STATUS_MAP[raw] ?? "open";
  if (status === "open") {
    if (item.ignored_at !== null && item.ignored_at !== undefined) status = "ignored";
    else if (item.closed_at !== null && item.closed_at !== undefined) status = "resolved";
    else if (item.snooze_until !== null && item.snooze_until !== undefined) status = "ignored";
  }
  return status;
}

function severityFromScore(score: number): Severity {
  if (score <= 10) {
    if (score >= 9) return "critical";
    if (score >= 7) return "high";
    if (score >= 4) return "medium";
    if (score > 0) return "low";
    return "info";
  }
  if (score >= 90) return "critical";
  if (score >= 70) return "high";
  if (score >= 40) return "medium";
  if (score > 0) return "low";
  return "info";
}

function aikidoSeverity(item: Record<string, unknown>): Severity {
  const label = str(item.severity);
  if (label) return normalizeSeverity(label);
  const score = numberValue(item.severity_score) ?? numberValue(item.original_cvss_severity_score);
  return score === undefined ? "info" : severityFromScore(score);
}

function aikidoFingerprint(item: Record<string, unknown>): string {
  const issueId = str(item.id) ?? str(item.group_id);
  if (issueId) return `aikido:${issueId}`;
  const basis = [
    normalizeText(str(item.rule_id) ?? str(item.rule)),
    normalizeText(str(item.code_repo_name)),
    normalizeText(str(item.affected_file)),
    normalizeText(str(item.affected_package)),
    normalizeText(str(item.domain_name)),
  ].join("\0");
  return `aikido:${sha256Hex(basis)}`;
}

function positiveInt(value: unknown): number | undefined {
  const n = numberValue(value);
  if (n === undefined || n <= 0) return undefined;
  return Math.trunc(n);
}

function buildDescription(item: Record<string, unknown>, file: string | undefined, line: number | undefined): string {
  const parts: string[] = [];
  const rule = str(item.rule) ?? str(item.rule_id);
  if (rule) parts.push(rule);
  const affectedPackage = str(item.affected_package);
  if (affectedPackage) {
    const installed = str(item.installed_version);
    parts.push(`Affected package: ${affectedPackage}${installed ? ` (installed: ${installed})` : ""}`);
  }
  if (file) {
    const endLine = positiveInt(item.end_line);
    const range = line && endLine && endLine > line ? `${line}-${endLine}` : line ? `${line}` : "";
    parts.push(`Affected file: ${file}${range ? `:${range}` : ""}`);
  }
  const exploitability = str(item.exploitability);
  if (exploitability) parts.push(`Exploitability: ${exploitability}`);
  return parts.join("\n");
}

function aikidoItems(data: unknown): unknown[] {
  if (Array.isArray(data)) return data;
  const root = asRecord(data);
  if (!root) throw new Error("Aikido input must be an array of issues, or an object with issues/findings/items");
  if (Array.isArray(root.issues)) return root.issues;
  if (Array.isArray(root.findings)) return root.findings;
  if (Array.isArray(root.items)) return root.items;
  throw new Error("Aikido input must be an array of issues, or an object with issues/findings/items");
}

export function parseAikido(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const items = aikidoItems(data);
  const findings: CanonicalFindingInput[] = [];
  const repos = new Set<string>();

  for (const raw of items) {
    const item = asRecord(raw);
    if (!item) continue;

    const issueId = str(item.id) ?? str(item.group_id);
    const rule = str(item.rule);
    const ruleId = str(item.rule_id);
    const title = rule ?? ruleId ?? (issueId ? `Aikido issue ${issueId}` : undefined);
    if (!title) continue;

    const fingerprint = aikidoFingerprint(item);
    const affectedFile = str(item.affected_file);
    const affectedPackage = str(item.affected_package);
    const installedVersion = str(item.installed_version);
    const patchedVersions = strList(item.patched_versions);
    const cweClasses = strList(item.cwe_classes);
    const line = positiveInt(item.start_line);
    const endLine = positiveInt(item.end_line);
    const status = aikidoStatus(item);
    const rawStatus = str(item.status);

    const domainName = str(item.domain_name);
    const codeRepoName = str(item.code_repo_name);
    const containerRepoName = str(item.container_repo_name);
    const virtualMachineName = str(item.virtual_machine_name);
    if (codeRepoName) repos.add(codeRepoName);

    const assets: Array<{
      kind: "url" | "domain" | "ip" | "host" | "app" | "other";
      value: string;
      label?: string;
    }> = [];
    if (domainName) {
      assets.push({
        kind: /^https?:\/\//i.test(domainName) ? "url" : "domain",
        value: domainName,
        label: "domain",
      });
    }
    if (codeRepoName) assets.push({ kind: "app", value: codeRepoName, label: "code_repo" });
    if (containerRepoName) assets.push({ kind: "app", value: containerRepoName, label: "container_repo" });
    if (virtualMachineName) assets.push({ kind: "host", value: virtualMachineName, label: "virtual_machine" });

    const location = affectedFile
      ? { kind: "source" as const, file: affectedFile, line, description: rule ?? ruleId }
      : domainName
        ? { kind: "url" as const, url: domainName, description: rule ?? ruleId }
        : virtualMachineName
          ? { kind: "host" as const, asset: virtualMachineName, description: rule ?? ruleId }
          : codeRepoName
            ? { kind: "asset" as const, asset: codeRepoName, description: rule ?? ruleId }
            : undefined;

    const remediation = patchedVersions.length
      ? {
          strategy: affectedPackage
            ? `Upgrade ${affectedPackage}${installedVersion ? ` from ${installedVersion}` : ""} to a patched version: ${patchedVersions.join(", ")}.`
            : `Upgrade to a patched version: ${patchedVersions.join(", ")}.`,
          patched_versions: patchedVersions,
        }
      : undefined;

    findings.push({
      source_id: issueId ?? fingerprint,
      source_fingerprint: fingerprint,
      title,
      description: buildDescription(item, affectedFile, line),
      category: rule ?? ruleId,
      cwe: normalizeCweIds(cweClasses),
      advisory_ids: normalizeAdvisoryIds(strList(item.cve_ids ?? item.cve ?? item.cves)),
      rule_id: ruleId ?? rule,
      fix: patchedVersions.length
        ? {
            available: true,
            versions: patchedVersions,
            package: affectedPackage,
            notes: `Patched versions: ${patchedVersions.join(", ")}`,
          }
        : undefined,
      severity: aikidoSeverity(item),
      status_hint: status,
      verification_hint: "not_assessed",
      location,
      assets: assets.length ? assets : undefined,
      evidence: {
        attack_surface: str(item.attack_surface),
        type: str(item.type),
        rule: rule,
        rule_id: ruleId,
        affected_package: affectedPackage,
        affected_file: affectedFile,
        start_line: line,
        end_line: endLine,
        installed_version: installedVersion,
        patched_versions: patchedVersions,
        programming_language: str(item.programming_language),
        license: str(item.license),
        exploitability: str(item.exploitability),
        first_detected_at: numberValue(item.first_detected_at),
        actionable_at: numberValue(item.actionable_at),
        sla_days: numberValue(item.sla_days),
        sla_remediate_by: numberValue(item.sla_remediate_by),
        ignored_at: numberValue(item.ignored_at),
        ignored_by: str(item.ignored_by),
        closed_at: numberValue(item.closed_at),
        snooze_until: numberValue(item.snooze_until),
        code_repo_id: numberValue(item.code_repo_id),
        code_repo_name: codeRepoName,
        code_repo_branch_name: str(item.code_repo_branch_name),
        container_repo_id: numberValue(item.container_repo_id),
        container_repo_name: containerRepoName,
        domain_id: numberValue(item.domain_id),
        domain_name: domainName,
        virtual_machine_id: numberValue(item.virtual_machine_id),
        virtual_machine_name: virtualMachineName,
        pentest_project_id: numberValue(item.pentest_project_id),
        assessment_id: numberValue(item.assessment_id),
      },
      remediation,
      severity_detail: {
        severity: str(item.severity),
        severity_score: numberValue(item.severity_score),
        original_cvss_severity_score: numberValue(item.original_cvss_severity_score),
        exploitability: str(item.exploitability),
      },
      source_verdict: rawStatus ?? status,
      source_metadata: {
        aikido_issue_id: issueId,
        aikido_group_id: str(item.group_id),
        rule_id: ruleId,
        type: str(item.type),
        attack_surface: str(item.attack_surface),
        code_repo_id: numberValue(item.code_repo_id),
        code_repo_name: codeRepoName,
        code_repo_branch_name: str(item.code_repo_branch_name),
        container_repo_id: numberValue(item.container_repo_id),
        container_repo_name: containerRepoName,
        domain_id: numberValue(item.domain_id),
        domain_name: domainName,
        virtual_machine_id: numberValue(item.virtual_machine_id),
        virtual_machine_name: virtualMachineName,
        pentest_project_id: numberValue(item.pentest_project_id),
        assessment_id: numberValue(item.assessment_id),
        first_detected_at: numberValue(item.first_detected_at),
        sla_remediate_by: numberValue(item.sla_remediate_by),
      },
      raw,
    });
  }

  return {
    tool: "aikido",
    toolVersion: options.toolVersion,
    sourceRef: options.sourceRef,
    runStatus: options.partial ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: [],
    metadata: { format: "aikido", repos: [...repos] },
  };
}

export const aikidoAdapter: ToolAdapter = {
  id: "aikido",
  parse: parseAikido,
};
