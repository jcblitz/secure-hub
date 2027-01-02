import {
  isPriorityLane,
  type PriorityLane,
  type TargetCriticality,
  type TargetEnvironment,
  TARGET_CRITICALITIES,
  TARGET_ENVIRONMENTS,
} from "@secure-hub/contracts";
import { ApiError, parseCsvParam } from "@/lib/http";

export interface QueueFilters {
  campaign: string;
  target?: string;
  labels?: string[];
  lanes?: PriorityLane[];
  owner?: string;
  criticality?: TargetCriticality;
  environment?: TargetEnvironment;
  includeAccept: boolean;
  page: number;
  pageSize: number;
}

function values(params: URLSearchParams, ...keys: string[]): string[] {
  const out: string[] = [];
  for (const key of keys) {
    for (const value of params.getAll(key)) out.push(...parseCsvParam(value));
  }
  return [...new Set(out.map((value) => value.trim()).filter(Boolean))];
}

function positive(value: string | null, fallback: number): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : fallback;
}

export function queueFiltersFromSearchParams(params: URLSearchParams): QueueFilters {
  const laneValues = values(params, "lane", "lanes");
  for (const lane of laneValues) {
    if (!isPriorityLane(lane)) throw new ApiError(400, "invalid_filter", `Unknown lane: ${lane}`);
  }
  const criticality = params.get("criticality")?.trim() || undefined;
  if (criticality && !(TARGET_CRITICALITIES as readonly string[]).includes(criticality)) {
    throw new ApiError(400, "invalid_filter", `Unknown criticality: ${criticality}`);
  }
  const environment = params.get("environment")?.trim() || undefined;
  if (environment && !(TARGET_ENVIRONMENTS as readonly string[]).includes(environment)) {
    throw new ApiError(400, "invalid_filter", `Unknown environment: ${environment}`);
  }
  return {
    campaign: params.get("campaign")?.trim() || "main",
    target: params.get("target")?.trim() || undefined,
    labels: values(params, "label", "labels"),
    lanes: laneValues.length ? (laneValues as PriorityLane[]) : undefined,
    owner: params.get("owner")?.trim() || undefined,
    criticality: criticality as TargetCriticality | undefined,
    environment: environment as TargetEnvironment | undefined,
    includeAccept: params.get("include_accept") === "true",
    page: positive(params.get("page"), 1),
    pageSize: Math.min(200, positive(params.get("page_size"), 50)),
  };
}
