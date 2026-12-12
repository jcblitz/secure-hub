import {
  isFindingStatus,
  isSeverity,
  isVerificationStatus,
  type FindingStatus,
  type Severity,
  type VerificationStatus,
} from "@secure-hub/contracts";
import { ApiError, parseCsvParam } from "@/lib/http";
import type { FindingFilters } from "./service";

function values(params: URLSearchParams, ...keys: string[]): string[] {
  const out: string[] = [];
  for (const key of keys) {
    for (const value of params.getAll(key)) out.push(...parseCsvParam(value));
  }
  return [...new Set(out.map((value) => value.trim()).filter(Boolean))];
}

function parseStatuses(input: string[]): FindingStatus[] {
  for (const value of input) {
    if (!isFindingStatus(value)) throw new ApiError(400, "invalid_filter", `Unknown status: ${value}`);
  }
  return input as FindingStatus[];
}

function parseVerifications(input: string[]): VerificationStatus[] {
  for (const value of input) {
    if (!isVerificationStatus(value)) {
      throw new ApiError(400, "invalid_filter", `Unknown verification status: ${value}`);
    }
  }
  return input as VerificationStatus[];
}

function parseSeverities(input: string[]): Severity[] {
  for (const value of input) {
    if (!isSeverity(value)) throw new ApiError(400, "invalid_filter", `Unknown severity: ${value}`);
  }
  return input as Severity[];
}

function parsePositive(value: string | null, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

export function filtersFromSearchParams(params: URLSearchParams): FindingFilters {
  const detection = params.get("detection");
  if (detection && detection !== "detected" && detection !== "not_detected") {
    throw new ApiError(400, "invalid_filter", `Unknown detection state: ${detection}`);
  }
  const sort = params.get("sort") ?? "severity";
  if (!["severity", "last_seen", "first_seen", "title"].includes(sort)) {
    throw new ApiError(400, "invalid_filter", `Unknown sort: ${sort}`);
  }

  return {
    target: params.get("target")?.trim() || undefined,
    labels: values(params, "label", "labels"),
    campaign: params.get("campaign")?.trim() || "main",
    statuses: parseStatuses(values(params, "status")),
    verifications: parseVerifications(values(params, "verification")),
    severities: parseSeverities(values(params, "severity")),
    tool: params.get("tool")?.trim() || undefined,
    q: params.get("q")?.trim() || undefined,
    detection: (detection as "detected" | "not_detected" | null) ?? undefined,
    hasLinks: params.get("has_links") === "true" ? true : undefined,
    sort: sort as FindingFilters["sort"],
    page: parsePositive(params.get("page"), 1),
    pageSize: Math.min(200, parsePositive(params.get("page_size"), 50)),
  };
}
