import {
  evaluatePolicy,
  type DecisionPolicy,
  type FactorKey,
  type PriorityLane,
} from "@secure-hub/contracts";

export type OutcomeLabel = "verified_fixed" | "false_positive" | "open" | "failed" | "other";

export interface EvaluationDatasetItem {
  vulnerability_id: string;
  current_lane?: PriorityLane | null;
  current_rank_score?: number | null;
  buckets: Partial<Record<FactorKey, string>>;
  outcome?: OutcomeLabel | null;
}

export interface EvaluationResult {
  total: number;
  lane_distribution: Record<string, number>;
  changed_count: number;
  changed_examples: Array<{
    vulnerability_id: string;
    from_lane: string | null;
    to_lane: PriorityLane;
    from_score: number | null;
    to_score: number;
  }>;
  top_k_overlap: number;
  outcome_mix_by_lane: Record<string, Record<string, number>>;
  verified_above_false_positive_rate: number | null;
  ranked: Array<{ vulnerability_id: string; lane: PriorityLane; rank_score: number }>;
}

function laneOrderMap(policy: DecisionPolicy): Record<string, number> {
  const order: Record<string, number> = {};
  policy.lanes.forEach((entry, index) => {
    order[entry.id] = index;
  });
  return order;
}

function compareRows(
  a: { lane: PriorityLane; rank_score: number; vulnerability_id: string },
  b: { lane: PriorityLane; rank_score: number; vulnerability_id: string },
  order: Record<string, number>,
): number {
  const laneDiff = (order[a.lane] ?? 99) - (order[b.lane] ?? 99);
  if (laneDiff !== 0) return laneDiff;
  const scoreDiff = b.rank_score - a.rank_score;
  if (scoreDiff !== 0) return scoreDiff;
  return a.vulnerability_id.localeCompare(b.vulnerability_id);
}

function currentLaneOrder(policy: DecisionPolicy): Record<string, number> {
  return laneOrderMap(policy);
}

export function evaluateCandidatePolicy(
  dataset: EvaluationDatasetItem[],
  candidate: DecisionPolicy,
  options: { currentPolicy?: DecisionPolicy; topK?: number } = {},
): EvaluationResult {
  const currentOrderPolicy = options.currentPolicy ?? candidate;
  const currentOrder = currentLaneOrder(currentOrderPolicy);
  const laneDistribution: Record<string, number> = {};
  const outcomeMix: Record<string, Record<string, number>> = {};
  const ranked: Array<{ vulnerability_id: string; lane: PriorityLane; rank_score: number }> = [];
  const changed: EvaluationResult["changed_examples"] = [];

  for (const item of dataset) {
    const result = evaluatePolicy(item.buckets, candidate);
    laneDistribution[result.lane] = (laneDistribution[result.lane] ?? 0) + 1;
    ranked.push({ vulnerability_id: item.vulnerability_id, lane: result.lane, rank_score: result.rank_score });
    const outcome = item.outcome ?? "open";
    outcomeMix[result.lane] = outcomeMix[result.lane] ?? {};
    outcomeMix[result.lane]![outcome] = (outcomeMix[result.lane]![outcome] ?? 0) + 1;
    if (item.current_lane && item.current_lane !== result.lane) {
      changed.push({
        vulnerability_id: item.vulnerability_id,
        from_lane: item.current_lane,
        to_lane: result.lane,
        from_score: item.current_rank_score ?? null,
        to_score: result.rank_score,
      });
    }
  }

  ranked.sort((a, b) => compareRows(a, b, currentOrder));
  const currentRanked = dataset
    .filter((item) => item.current_lane)
    .map((item) => ({
      vulnerability_id: item.vulnerability_id,
      lane: item.current_lane!,
      rank_score: item.current_rank_score ?? 0,
    }))
    .sort((a, b) => compareRows(a, b, currentOrder));
  const k = Math.min(options.topK ?? 20, ranked.length, currentRanked.length || ranked.length);
  let topKOverlap = 0;
  if (k > 0 && currentRanked.length) {
    const currentTop = new Set(currentRanked.slice(0, k).map((row) => row.vulnerability_id));
    topKOverlap = ranked.slice(0, k).filter((row) => currentTop.has(row.vulnerability_id)).length / k;
  }

  const position = new Map(ranked.map((row, index) => [row.vulnerability_id, index]));
  const verified = dataset.filter((item) => item.outcome === "verified_fixed");
  const falsePositives = dataset.filter((item) => item.outcome === "false_positive");
  let orderedPairs = 0;
  let totalPairs = 0;
  for (const v of verified) {
    for (const fp of falsePositives) {
      totalPairs += 1;
      if ((position.get(v.vulnerability_id) ?? 0) < (position.get(fp.vulnerability_id) ?? 0)) orderedPairs += 1;
    }
  }

  return {
    total: dataset.length,
    lane_distribution: laneDistribution,
    changed_count: changed.length,
    changed_examples: changed.slice(0, 50),
    top_k_overlap: Number(topKOverlap.toFixed(3)),
    outcome_mix_by_lane: outcomeMix,
    verified_above_false_positive_rate: totalPairs ? Number((orderedPairs / totalPairs).toFixed(3)) : null,
    ranked,
  };
}

export function outcomeFromKinds(kinds: string[]): OutcomeLabel {
  if (kinds.includes("verification_verified")) return "verified_fixed";
  if (kinds.includes("verification_failed")) return "failed";
  if (kinds.includes("false_positive")) return "false_positive";
  return "open";
}
