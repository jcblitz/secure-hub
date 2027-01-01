import type { CanonicalFindingInput } from "../schemas";
import { normalizeSeverity, type Severity } from "../enums";
import { normalizeText, sha256Hex } from "../identity";
import { normalizeAdvisoryIds } from "../weakness";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asArray, asRecord, dedupeFindings, firstLine, numberValue, str } from "./common";

function jsonStrings(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  return value.filter((entry): entry is string => typeof entry === "string");
}

function severityFromNumber(value: number): Severity {
  if (value >= 9) return "critical";
  if (value >= 7) return "high";
  if (value >= 4) return "medium";
  if (value > 0) return "low";
  return "info";
}

function severityFromLevel(level: string | undefined): Severity {
  switch ((level ?? "").toLowerCase()) {
    case "error":
      return "high";
    case "warning":
      return "medium";
    case "note":
      return "low";
    default:
      return "info";
  }
}

function resultSeverity(
  result: Record<string, unknown>,
  rule: Record<string, unknown> | null,
): Severity {
  const props = asRecord(result.properties);
  const ruleProps = asRecord(rule?.properties);
  const raw = props?.["security-severity"] ?? ruleProps?.["security-severity"];
  const numeric = numberValue(raw);
  if (numeric !== undefined) return severityFromNumber(numeric);
  const level =
    str(result.level) ??
    str(asRecord(rule?.defaultConfiguration)?.level);
  return normalizeSeverity(severityFromLevel(level));
}

function sarifFingerprint(
  result: Record<string, unknown>,
  ruleId: string | undefined,
  file: string | undefined,
  line: number | undefined,
  message: string | undefined,
): string {
  const partial = asRecord(result.partialFingerprints);
  if (partial) {
    const values = Object.keys(partial)
      .sort()
      .map((key) => str(partial[key]))
      .filter((v): v is string => Boolean(v));
    if (values.length) return `sarif:${values.join("|")}`;
  }
  return `sarif:${sha256Hex(
    [normalizeText(ruleId), normalizeText(file), line ?? "", normalizeText(message)].join("\0"),
  )}`;
}

export function parseSarif(data: unknown, options: AdapterOptions = {}): AdapterResult {
  const root = asRecord(data);
  if (!root || !Array.isArray(root.runs)) {
    throw new Error("SARIF input must be an object with a runs array");
  }

  const findings: CanonicalFindingInput[] = [];
  const drivers: Array<Record<string, unknown>> = [];
  let partial = Boolean(options.partial);
  let firstDriverName: string | undefined;

  for (const runRaw of root.runs) {
    const run = asRecord(runRaw);
    if (!run) continue;
    const driver = asRecord(asRecord(run.tool)?.driver);
    if (driver) {
      drivers.push(driver);
      if (!firstDriverName) firstDriverName = str(driver.name);
    }
    const driverName = str(driver?.name) ?? "unknown";
    const driverVersion = str(driver?.version);
    const rules = asArray(driver?.rules).map(asRecord);

    for (const invocationRaw of asArray(run.invocations)) {
      const invocation = asRecord(invocationRaw);
      if (invocation && invocation.executionSuccessful === false) partial = true;
    }

    for (const resultRaw of asArray(run.results)) {
      const result = asRecord(resultRaw);
      if (!result) continue;
      const ruleId = str(result.ruleId);
      const ruleIndex = numberValue(result.ruleIndex);
      const rule = ruleIndex !== undefined && rules[ruleIndex] ? rules[ruleIndex] : null;
      const message = str(asRecord(result.message)?.text) ?? str(asRecord(result.message)?.markdown);
      if (!message) continue;

      const location = asRecord(asArray(result.locations)[0]);
      const physical = asRecord(location?.physicalLocation);
      const artifact = asRecord(physical?.artifactLocation);
      const region = asRecord(physical?.region);
      let file = str(artifact?.uri);
      if (file?.startsWith("file://")) {
        try {
          file = decodeURIComponent(new URL(file).pathname);
        } catch {
          file = file.replace(/^file:\/\//, "");
        }
      }
      const line = numberValue(region?.startLine);
      const column = numberValue(region?.startColumn);

      const suppressions = asArray(result.suppressions);
      const statusHint = suppressions.length > 0 ? "risk_accepted" : "open";
      const fingerprint = sarifFingerprint(result, ruleId, file, line, message);

      findings.push({
        source_id: fingerprint,
        source_fingerprint: fingerprint,
        title: firstLine(message) ?? ruleId ?? "SARIF finding",
        description: message,
        category: ruleId,
        rule_id: ruleId,
        advisory_ids: normalizeAdvisoryIds([
          ...jsonStrings(asRecord(result.properties)?.cve),
          ...jsonStrings(asRecord(rule?.properties)?.cve),
          ...jsonStrings(asRecord(result.properties)?.tags),
          ...jsonStrings(asRecord(rule?.properties)?.tags),
        ]),
        severity: resultSeverity(result, rule),
        confidence: undefined,
        status_hint: statusHint,
        verification_hint: "not_assessed",
        location: file
          ? {
              kind: "source",
              file,
              line,
              column,
              description: str(rule?.name),
            }
          : undefined,
        evidence: {
          ruleId,
          level: str(result.level),
          properties: asRecord(result.properties) ?? undefined,
          suppressions,
          rule: rule ?? undefined,
          helpUri: str(rule?.helpUri),
        },
        remediation: rule ? { strategy: str(asRecord(rule.help)?.text) } : undefined,
        severity_detail: {
          level: str(result.level),
          security_severity: asRecord(result.properties)?.["security-severity"],
        },
        source_verdict: str(result.level) ?? "unknown",
        source_metadata: {
          driver: driverName,
          driver_version: driverVersion,
          rule_id: ruleId,
          rule_index: ruleIndex,
        },
        raw: resultRaw,
      });
    }
  }

  const driverKey = normalizeText(firstDriverName ?? "unknown").replace(/[^a-z0-9._-]+/g, "-") || "unknown";

  return {
    tool: `sarif:${driverKey}`,
    toolVersion: options.toolVersion ?? (drivers.length === 1 ? str(drivers[0]?.version) : undefined),
    sourceRef: options.sourceRef,
    runStatus: partial ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: [],
    metadata: { format: "sarif", drivers },
  };
}

export const sarifAdapter: ToolAdapter = {
  id: "sarif",
  parse: parseSarif,
};
