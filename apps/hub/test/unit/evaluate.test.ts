import { describe, expect, it } from "vitest";
import { DEFAULT_DECISION_POLICY } from "@secure-hub/contracts";
import { evaluateCandidatePolicy, outcomeFromKinds } from "@/lib/decisions/evaluate";

describe("policy evaluation replay", () => {
  const dataset = [
    {
      vulnerability_id: "v1",
      current_lane: "fix_now" as const,
      current_rank_score: 100,
      buckets: { severity: "high", confidence: "high", exposure: "internet", "exploitability.kev": "yes", lifecycle: "active" },
      outcome: "verified_fixed" as const,
    },
    {
      vulnerability_id: "v2",
      current_lane: "plan" as const,
      current_rank_score: 10,
      buckets: { severity: "low", confidence: "high", exposure: "internal", "exploitability.kev": "no", lifecycle: "active" },
      outcome: "false_positive" as const,
    },
  ];

  it("reports lane changes, distribution, and outcome ordering", () => {
    const monitorPolicy = {
      ...DEFAULT_DECISION_POLICY,
      version: 2,
      rules: [{ id: "monitor-all", lane: "monitor" as const, when: { always: true as const } }],
    };
    const result = evaluateCandidatePolicy(dataset, monitorPolicy);
    expect(result.total).toBe(2);
    expect(result.changed_count).toBe(2);
    expect(result.lane_distribution.monitor).toBe(2);
    expect(result.top_k_overlap).toBeLessThanOrEqual(1);
    expect(result.outcome_mix_by_lane.monitor?.verified_fixed).toBe(1);
    expect(result.outcome_mix_by_lane.monitor?.false_positive).toBe(1);
  });

  it("maps feedback kinds to outcome labels", () => {
    expect(outcomeFromKinds(["triage_status"])).toBe("open");
    expect(outcomeFromKinds(["false_positive"])).toBe("false_positive");
    expect(outcomeFromKinds(["verification_failed"])).toBe("failed");
    expect(outcomeFromKinds(["verification_verified"])).toBe("verified_fixed");
  });
});
