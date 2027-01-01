import type { CanonicalFindingInput } from "../schemas";
import {
  normalizeSeverity,
  type FindingStatus,
  type VerificationStatus,
} from "../enums";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asArray, asRecord, dedupeFindings, numberValue, str, strList } from "./common";
import { normalizeAdvisoryIds, normalizeCweIds } from "../weakness";

function checkMapping(check: Record<string, unknown> | null): {
  status: FindingStatus;
  verification: VerificationStatus;
  verdict: string;
} {
  const verdict = str(check?.verdict) ?? "unchecked";
  switch (verdict) {
    case "confirmed":
      return { status: "confirmed", verification: "not_assessed", verdict };
    case "primitive":
      return { status: "open", verification: "blocked", verdict };
    case "refuted":
    case "not-security":
      return { status: "false_positive", verification: "not_assessed", verdict };
    case "unclear":
    default:
      return { status: "open", verification: "not_assessed", verdict };
  }
}

export function parseUnitReview(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const root = asRecord(data);
  if (!root || !Array.isArray(root.findings)) {
    throw new Error("unit-review findings.json must be an object with a findings array");
  }

  const summary = asRecord(root.summary);
  const units = asRecord(summary?.units);
  const failedUnits = numberValue(units?.failed) ?? 0;

  const findings: CanonicalFindingInput[] = [];
  for (const raw of root.findings) {
    const item = asRecord(raw);
    if (!item) continue;
    const title = str(item.title);
    if (!title) continue;

    const id = str(item.id);
    const check = asRecord(item.check);
    const mapping = checkMapping(check);
    const impact = str(item.impact);
    const fix = str(item.fix);

    findings.push({
      source_id: id,
      source_fingerprint: id,
      title,
      description: impact ?? str(item.description) ?? "",
      root_cause: str(item.missing_control),
      intended_behavior: str(item.holds_if),
      impact,
      category: str(item.category),
      cwe: normalizeCweIds(strList(item.cwe)),
      advisory_ids: normalizeAdvisoryIds(strList(item.advisory_ids ?? item.cve_ids ?? item.cve)),
      rule_id: str(item.category),
      severity: normalizeSeverity(str(item.severity)),
      confidence: str(item.confidence),
      status_hint: mapping.status,
      verification_hint: mapping.verification,
      location: str(item.file)
        ? {
            kind: "source",
            file: str(item.file),
            line: numberValue(item.line),
          }
        : undefined,
      evidence: {
        attacker: str(item.attacker),
        path: str(item.path),
        missing_control: str(item.missing_control),
        impact,
        fix,
        check: check ?? undefined,
        threat_model_refs: strList(item.threat_model_refs),
        threat_model_conflict: item.threat_model_conflict ?? undefined,
        holds_if: str(item.holds_if),
        first_seen: str(item.first_seen),
      },
      remediation: fix ? { strategy: fix } : undefined,
      severity_detail: { severity: str(item.severity), confidence: str(item.confidence) },
      source_verdict: mapping.verdict,
      source_metadata: {
        check: check ?? undefined,
        first_seen: str(item.first_seen),
        threat_model_refs: strList(item.threat_model_refs),
        threat_model_conflict: item.threat_model_conflict ?? undefined,
        holds_if: str(item.holds_if),
      },
      raw,
    });
  }

  const notDetected = asArray(root.not_seen_again)
    .map(asRecord)
    .map((item) => str(item?.id))
    .filter((id): id is string => Boolean(id));

  return {
    tool: "security-audit-skill",
    toolVersion: options.toolVersion,
    sourceRef: options.sourceRef ?? str(root.commit),
    runStatus: options.partial || failedUnits > 0 ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: notDetected,
    metadata: {
      workflow: "unit-review",
      commit: str(root.commit),
      scope: asArray(root.scope),
      health: asRecord(root.health) ?? undefined,
      summary: summary ?? undefined,
    },
  };
}

export const unitReviewAdapter: ToolAdapter = {
  id: "security-audit/unit-review",
  parse: parseUnitReview,
};
