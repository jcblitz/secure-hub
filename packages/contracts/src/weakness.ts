import type { Severity } from "./enums";

export function normalizeCweId(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const match = /\bCWE-(\d+)\b/i.exec(value.trim());
  return match ? `CWE-${Number(match[1])}` : undefined;
}

export function normalizeCweIds(values: string[] | null | undefined): string[] {
  const out = new Set<string>();
  for (const value of values ?? []) {
    const id = normalizeCweId(value);
    if (id) out.add(id);
  }
  return [...out];
}

const ADVISORY_PATTERN = /\b(CVE-\d{4}-\d{4,}|GHSA-[0-9a-z]{4}-[0-9a-z]{4}-[0-9a-z]{4}|OSV-\d{4}-\d+)\b/i;

export function normalizeAdvisoryId(value: string | null | undefined): string | undefined {
  if (!value) return undefined;
  const match = ADVISORY_PATTERN.exec(value.trim());
  return match ? match[1]!.toUpperCase() : undefined;
}

export function normalizeAdvisoryIds(values: string[] | null | undefined): string[] {
  const out = new Set<string>();
  for (const value of values ?? []) {
    const id = normalizeAdvisoryId(value);
    if (id) out.add(id);
  }
  return [...out];
}

function collectStrings(value: unknown, keyHint: string, out: Set<string>): void {
  if (typeof value === "string") {
    if (
      /cve|ghsa|osv|advisory|vulnerability[_-]?id/i.test(keyHint) ||
      ADVISORY_PATTERN.test(value)
    ) {
      const id = normalizeAdvisoryId(value);
      if (id) out.add(id);
    }
    return;
  }
  if (Array.isArray(value)) {
    for (const entry of value) collectStrings(entry, keyHint, out);
    return;
  }
  if (value && typeof value === "object") {
    for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
      collectStrings(entry, key, out);
    }
  }
}

export interface AdvisoryFindingLike {
  advisory_ids?: string[] | null;
  advisoryIds?: string[] | null;
  evidence?: Record<string, unknown> | null;
  sourceMetadata?: Record<string, unknown> | null;
  source_metadata?: Record<string, unknown> | null;
}

export function extractAdvisoryIds(finding: AdvisoryFindingLike): string[] {
  const out = new Set<string>();
  for (const id of normalizeAdvisoryIds(finding.advisory_ids ?? finding.advisoryIds ?? [])) out.add(id);
  collectStrings(finding.evidence ?? undefined, "evidence", out);
  collectStrings(finding.sourceMetadata ?? finding.source_metadata ?? undefined, "metadata", out);
  return [...out];
}

export interface SecretFindingLike {
  category?: string | null;
  title?: string | null;
  cwe?: string[] | null;
  evidence?: Record<string, unknown> | null;
  sourceMetadata?: Record<string, unknown> | null;
}

export function isSecretFinding(finding: SecretFindingLike): boolean {
  const haystack = [finding.category, finding.title].filter(Boolean).join(" ");
  if (/secret|credential|api[_\s-]?key|private[_\s-]?key|password/i.test(haystack)) return true;
  if (normalizeCweIds(finding.cwe).some((id) => id === "CWE-798" || id === "CWE-312")) return true;
  const evidence = finding.evidence ?? {};
  const evidenceClass = typeof evidence.class === "string" ? evidence.class.toLowerCase() : "";
  if (evidenceClass === "secret" || evidenceClass === "secrets") return true;
  const category = typeof evidence.category === "string" ? evidence.category.toLowerCase() : "";
  if (category.includes("secret")) return true;
  const sourceMeta = finding.sourceMetadata ?? {};
  const metaCategory = typeof sourceMeta.category === "string" ? sourceMeta.category : "";
  return metaCategory.toLowerCase().includes("secret");
}

export function severityRank(severity: Severity): number {
  switch (severity) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    case "info":
      return 1;
    default:
      return 0;
  }
}
