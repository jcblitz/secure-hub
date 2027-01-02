import { z } from "zod";
import {
  COVERAGE_MATCH_MODES,
  COVERAGE_SOURCES,
  COVERAGE_SUBJECT_KINDS,
  type CoverageMatchMode,
  type CoverageSource,
  type CoverageSubjectKind,
} from "./enums";
import { normalizePath, normalizeText, normalizeUrlKey } from "./identity";

export const RunCoverageSubjectSchema = z.object({
  kind: z.enum(COVERAGE_SUBJECT_KINDS),
  key: z.string().min(1).max(4000),
  match: z.enum(COVERAGE_MATCH_MODES).default("exact"),
  label: z.string().max(1000).optional(),
});

export const RunCoverageSchema = z.object({
  subjects: z.array(RunCoverageSubjectSchema).max(5000).default([]),
  rules: z.array(z.string().max(500)).max(5000).optional(),
  source: z.enum(COVERAGE_SOURCES).optional(),
  notes: z.string().max(4000).optional(),
});

export type RunCoverageSubject = z.infer<typeof RunCoverageSubjectSchema>;
export type RunCoverageInput = z.input<typeof RunCoverageSchema>;
export type RunCoverage = z.output<typeof RunCoverageSchema>;

export interface SubjectRef {
  kind: CoverageSubjectKind;
  key: string;
}

export interface CoverageFindingLike {
  location?: Record<string, unknown> | null;
  assets?: unknown;
  evidence?: Record<string, unknown> | null;
}

export function normalizeCoverageSubject(kind: CoverageSubjectKind, key: string): string {
  const trimmed = key.trim();
  switch (kind) {
    case "file":
    case "repository":
      return normalizePath(trimmed);
    case "url":
      return normalizeUrlKey(trimmed);
    case "package":
    case "asset":
    case "host":
    case "endpoint":
    case "other":
    default:
      return normalizeText(trimmed);
  }
}

function assetEntries(assets: unknown): Array<{ kind?: string; value?: string }> {
  if (!Array.isArray(assets)) return [];
  return assets
    .filter((entry): entry is Record<string, unknown> => Boolean(entry) && typeof entry === "object")
    .map((entry) => ({
      kind: typeof entry.kind === "string" ? entry.kind : undefined,
      value: typeof entry.value === "string" ? entry.value : undefined,
    }));
}

export function findingSubjectRefs(finding: CoverageFindingLike): SubjectRef[] {
  const refs = new Map<string, SubjectRef>();
  const add = (kind: CoverageSubjectKind, raw: string | undefined | null) => {
    if (!raw || !raw.trim()) return;
    const key = normalizeCoverageSubject(kind, raw);
    if (!key) return;
    refs.set(`${kind}:${key}`, { kind, key });
  };

  const location = (finding.location ?? {}) as Record<string, unknown>;
  if (typeof location.file === "string") add("file", location.file);
  if (typeof location.url === "string") add("url", location.url);
  if (typeof location.asset === "string") add("asset", location.asset);

  const evidence = (finding.evidence ?? {}) as Record<string, unknown>;
  const packageRef =
    (typeof evidence.purl === "string" && evidence.purl) ||
    (typeof evidence.pkg_name === "string" && evidence.pkg_name) ||
    (typeof evidence.affected_package === "string" && evidence.affected_package) ||
    undefined;
  if (packageRef) add("package", packageRef);

  for (const asset of assetEntries(finding.assets)) {
    if (!asset.value) continue;
    if (asset.kind === "url") add("url", asset.value);
    else if (asset.kind === "host" || asset.kind === "domain" || asset.kind === "ip") add("host", asset.value);
    else if (asset.kind === "app") add("asset", asset.value);
    else add("other", asset.value);
  }

  return [...refs.values()];
}

function prefixCovers(prefix: string, value: string): boolean {
  if (value === prefix) return true;
  const clean = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  if (!clean) return true;
  return value.startsWith(`${clean}/`);
}

export function coversSubject(
  coverage: Array<Pick<RunCoverageSubject, "kind" | "key" | "match">>,
  ref: SubjectRef,
): boolean {
  for (const subject of coverage) {
    if (subject.kind !== ref.kind) continue;
    const subjectKey = normalizeCoverageSubject(subject.kind, subject.key);
    const refKey = normalizeCoverageSubject(ref.kind, ref.key);
    if (!subjectKey || !refKey) continue;
    if (subjectKey === refKey) return true;
    if (subject.match === "prefix" && prefixCovers(subjectKey, refKey)) return true;
  }
  return false;
}

export function runCoversRefs(
  coverage: Array<Pick<RunCoverageSubject, "kind" | "key" | "match">>,
  refs: SubjectRef[],
): { covered: boolean; missing: SubjectRef[]; reason?: "coverage_unknown" | "no_subject" | "coverage_incomplete" } {
  if (!refs.length) return { covered: false, missing: [], reason: "no_subject" };
  if (!coverage.length) return { covered: false, missing: refs, reason: "coverage_unknown" };
  const missing = refs.filter((ref) => !coversSubject(coverage, ref));
  if (missing.length) return { covered: false, missing, reason: "coverage_incomplete" };
  return { covered: true, missing: [] };
}

export function normalizeRunCoverage(coverage: RunCoverageInput, source: CoverageSource = "declared"): RunCoverage {
  const subjects = (coverage.subjects ?? []).map((subject) => ({
    kind: subject.kind,
    key: normalizeCoverageSubject(subject.kind, subject.key),
    match: (subject.match ?? "exact") as CoverageMatchMode,
    label: subject.label,
  }));
  return {
    subjects,
    rules: coverage.rules,
    source: coverage.source ?? source,
    notes: coverage.notes,
  };
}

export function inferCoverageFromRun(input: {
  coverage?: RunCoverageInput;
  scope?: string[] | null;
  tool: string;
}): RunCoverage {
  if (input.coverage && (input.coverage.subjects?.length || input.coverage.rules?.length || input.coverage.notes)) {
    return normalizeRunCoverage(input.coverage, "declared");
  }
  const sourceBased = input.tool === "security-audit-skill" || input.tool.startsWith("sarif:");
  const scopePaths = (input.scope ?? []).filter((entry) => typeof entry === "string" && entry.trim());
  if (sourceBased && scopePaths.length) {
    const subjects = scopePaths
      .filter((entry) => !/^[a-z][a-z0-9+.-]*:\/\//i.test(entry))
      .map((entry) => ({
        kind: "file" as const,
        key: normalizeCoverageSubject("file", entry),
        match: "prefix" as const,
      }));
    if (subjects.length) {
      return { subjects, source: "inferred" };
    }
  }
  return { subjects: [], source: "unknown" };
}
