import type { CanonicalFindingInput } from "../schemas";
import { normalizeSeverity, type FindingStatus, type VerificationStatus } from "../enums";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asArray, asRecord, dedupeFindings, numberValue, str } from "./common";
import { normalizeAdvisoryIds, normalizeCweIds } from "../weakness";

interface SixPhaseSeverity {
  likelihood?: { score?: string; reason?: string };
  impact?: { score?: string; reason?: string };
  overall_severity?: string;
}

function strListFrom(value: unknown): string[] {
  if (typeof value === "string") return value.split(/[\s,]+/).filter(Boolean);
  if (Array.isArray(value)) return value.filter((entry): entry is string => typeof entry === "string");
  return [];
}

function verdictMapping(verdict: string): {
  status: FindingStatus;
  verification: VerificationStatus;
} {
  switch (verdict) {
    case "confirmed":
      return { status: "confirmed", verification: "not_assessed" };
    case "needs_validation":
      return { status: "open", verification: "blocked" };
    case "rejected":
      return { status: "false_positive", verification: "not_assessed" };
    default:
      return { status: "open", verification: "not_assessed" };
  }
}

export function parseSixPhase(data: unknown, options: AdapterOptions = {}): AdapterResult {
  if (!Array.isArray(data)) {
    throw new Error("six-phase findings.json must be a JSON array");
  }

  const findings: CanonicalFindingInput[] = [];
  for (const raw of data) {
    const item = asRecord(raw);
    if (!item) continue;
    const verdict = str(item.verdict) ?? "confirmed";
    const fingerprint = str(item.fingerprint);
    const title = str(item.title);
    if (!title) continue;

    const trace = asArray(item.trace);
    const evidenceItems = asArray(item.evidence);
    const conditions = asArray(item.conditions);
    const firstLocation =
      trace.map(asRecord).find((t) => t && str(t.file)) ??
      evidenceItems.map(asRecord).find((e) => e && str(e.file));

    const severity = (asRecord(item.severity) ?? {}) as SixPhaseSeverity;
    const mapping = verdictMapping(verdict);

    findings.push({
      source_id: fingerprint,
      source_fingerprint: fingerprint,
      title,
      description: str(item.description) ?? "",
      root_cause: str(item.root_cause) ?? str(item.claimed_root_cause),
      intended_behavior: str(item.intended_behavior),
      category: undefined,
      cwe: normalizeCweIds(strListFrom(item.cwe)),
      advisory_ids: normalizeAdvisoryIds(strListFrom(item.advisory_ids ?? item.cve_ids ?? item.cve)),
      rule_id: str(item.rule_id) ?? str(item.fingerprint),
      severity: normalizeSeverity(severity.overall_severity),
      confidence: str(asRecord(item.confidence)?.score),
      status_hint: mapping.status,
      verification_hint: mapping.verification,
      location: firstLocation
        ? {
            kind: "source",
            file: str(firstLocation.file),
            line: numberValue(firstLocation.line),
            description: str(firstLocation.description),
          }
        : undefined,
      evidence: {
        trace,
        items: evidenceItems,
        conditions,
        blockers: asArray(item.blockers),
        validation_plan: asRecord(item.validation_plan) ?? undefined,
        claimed_root_cause: str(item.claimed_root_cause),
        reason: str(item.reason),
        severity,
        confidence: asRecord(item.confidence) ?? undefined,
      },
      execution: asRecord(item.execution) ?? undefined,
      remediation: asRecord(item.remediation) ?? undefined,
      conditions: conditions.map(asRecord).filter((c): c is Record<string, unknown> => Boolean(c)),
      severity_detail: asRecord(item.severity) ?? undefined,
      source_verdict: verdict,
      source_metadata: {
        verdict,
        claimed_root_cause: str(item.claimed_root_cause),
        blockers: asArray(item.blockers),
        validation_plan: asRecord(item.validation_plan) ?? undefined,
        reason: str(item.reason),
      },
      raw,
    });
  }

  return {
    tool: "security-audit-skill",
    toolVersion: options.toolVersion,
    sourceRef: options.sourceRef,
    runStatus: options.partial ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: [],
    metadata: { workflow: "six-phase" },
  };
}

export const sixPhaseAdapter: ToolAdapter = {
  id: "security-audit/six-phase",
  parse: parseSixPhase,
};
