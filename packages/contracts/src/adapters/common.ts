import type { CanonicalFindingInput } from "../schemas";
import { normalizeText } from "../identity";

export function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function asArray(value: unknown): unknown[] {
  return Array.isArray(value) ? value : [];
}

export function str(value: unknown): string | undefined {
  if (typeof value === "string" && value.trim()) return value;
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  return undefined;
}

export function strList(value: unknown): string[] {
  if (Array.isArray(value)) return value.map((v) => str(v)).filter((v): v is string => Boolean(v));
  const single = str(value);
  return single ? [single] : [];
}

export function numberValue(value: unknown): number | undefined {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value === "string") {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return undefined;
}

export function firstLine(value: string | undefined, max = 300): string | undefined {
  if (!value) return undefined;
  const line = value.split(/\r?\n/).find((l) => l.trim()) ?? value;
  const trimmed = line.trim();
  return trimmed.length > max ? `${trimmed.slice(0, max - 1)}…` : trimmed;
}

export function jsonValue(value: unknown): Record<string, unknown> | undefined {
  return asRecord(value) ?? undefined;
}

/** Keep one finding per fingerprint within a single run (the run/source unique key). */
export function dedupeFindings(findings: CanonicalFindingInput[]): CanonicalFindingInput[] {
  const seen = new Set<string>();
  const out: CanonicalFindingInput[] = [];
  for (const finding of findings) {
    const key = normalizeText(finding.source_fingerprint || finding.source_id || finding.title);
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out;
}
