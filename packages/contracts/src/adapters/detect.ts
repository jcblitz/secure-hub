import { asRecord, numberValue, str } from "./common";
import type { AdapterOptions, AdapterResult, DetectedShape } from "./types";
import { parseSixPhase } from "./six-phase";
import { parseUnitReview } from "./unit-review";
import { parseSarif } from "./sarif";
import { parseArtex } from "./artex";
import { parseAikido } from "./aikido";
import { parseTrivy } from "./trivy";

function looksLikeAikidoIssue(first: Record<string, unknown>): boolean {
  if (
    "rule_id" in first &&
    ("affected_file" in first || "affected_package" in first || "attack_surface" in first || "severity" in first)
  ) {
    return true;
  }
  if ("attack_surface" in first && "severity" in first && "status" in first) return true;
  if ("rule" in first && "severity" in first && "status" in first) return true;
  return "group_id" in first && "rule" in first && "severity" in first;
}

function looksLikeTrivyReport(root: Record<string, unknown>): boolean {
  const schemaVersion = numberValue(root.SchemaVersion);
  if (schemaVersion === undefined || schemaVersion < 2) return false;
  if ("runs" in root || "findings" in root) return false;
  return (
    "ArtifactName" in root ||
    "ArtifactType" in root ||
    "Results" in root ||
    "Metadata" in root ||
    "Trivy" in root ||
    "CreatedAt" in root ||
    "ReportID" in root
  );
}

export function detectShape(data: unknown): DetectedShape {
  if (Array.isArray(data)) {
    const first = asRecord(data[0]);
    if (!first) return "unknown";
    if ("verdict" in first && "fingerprint" in first) return "six-phase";
    if (looksLikeAikidoIssue(first)) return "aikido";
    if ("vulnclass" in first || ("status" in first && "severity" in first && "summary" in first)) return "artex";
    if ("title" in first && "severity" in first) return "canonical";
    return "unknown";
  }

  const root = asRecord(data);
  if (!root) return "unknown";
  const version = str(root.version);
  if (version?.startsWith("2.1.0") && Array.isArray(root.runs)) return "sarif";
  if (looksLikeTrivyReport(root)) return "trivy";
  if (Array.isArray(root.findings)) {
    const summary = asRecord(root.summary);
    if (summary?.units) return "unit-review";
    if (root.target && root.run) return "canonical";
    const first = asRecord(root.findings[0]);
    if (first && looksLikeAikidoIssue(first)) return "aikido";
    if (first && ("vulnclass" in first || ("status" in first && "severity" in first && "summary" in first))) return "artex";
    if (first && "title" in first) return "canonical";
  }
  if (Array.isArray(root.issues)) {
    const first = asRecord(root.issues[0]);
    if (first && looksLikeAikidoIssue(first)) return "aikido";
  }
  if (Array.isArray(root.items)) {
    const first = asRecord(root.items[0]);
    if (first && looksLikeAikidoIssue(first)) return "aikido";
    if (first && ("vulnclass" in first || ("status" in first && "severity" in first && "summary" in first))) return "artex";
  }
  return "unknown";
}

export function parseSecurityAudit(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const shape = detectShape(data);
  if (shape === "six-phase") return parseSixPhase(data, options);
  if (shape === "unit-review") return parseUnitReview(data, options);
  throw new Error("Unrecognized security-audit-skill output (expected six-phase findings.json or unit-review findings.json)");
}

export function parseAuto(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const shape = detectShape(data);
  switch (shape) {
    case "six-phase":
      return parseSixPhase(data, options);
    case "unit-review":
      return parseUnitReview(data, options);
    case "sarif":
      return parseSarif(data, options);
    case "artex":
      return parseArtex(data, options);
    case "aikido":
      return parseAikido(data, options);
    case "trivy":
      return parseTrivy(data, options);
    default:
      throw new Error(
        `Unrecognized findings format (detected: ${shape}). Use --tool to choose six-phase, unit-review, sarif, artex, aikido, trivy or canonical.`,
      );
  }
}
