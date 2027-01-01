import { z } from "zod";
import {
  CONTEXT_CONFIDENCES,
  FACTOR_KEYS,
  LIFECYCLE_BUCKETS,
  PRIORITY_LANES,
  type ContextConfidence,
  type FactorKey,
  type LifecycleBucket,
  type PriorityLane,
} from "./enums";

export const FactorFactSchema = z.object({
  bucket: z.string(),
  value: z.unknown().optional(),
  known: z.boolean(),
  source: z.string(),
  as_of: z.string().optional(),
  confidence: z.enum(CONTEXT_CONFIDENCES).default("unknown"),
  detail: z.string().optional(),
});
export type FactorFact = z.infer<typeof FactorFactSchema>;

export const DecisionFactorsSchema = z.object({
  severity: FactorFactSchema,
  confidence: FactorFactSchema,
  "exploitability.kev": FactorFactSchema,
  "exploitability.epss": FactorFactSchema,
  exposure: FactorFactSchema,
  reachability: FactorFactSchema,
  environment: FactorFactSchema,
  criticality: FactorFactSchema,
  fix: FactorFactSchema,
  lifecycle: FactorFactSchema,
  time_sensitivity: FactorFactSchema,
  detector_trust: FactorFactSchema,
});
export type DecisionFactors = z.infer<typeof DecisionFactorsSchema>;

export const RecommendedActionSchema = z.object({
  type: z.string(),
  summary: z.string(),
  details: z.record(z.string(), z.unknown()).optional(),
});
export type RecommendedAction = z.infer<typeof RecommendedActionSchema>;

export const DecisionPacketSchema = z.object({
  vulnerability_id: z.string(),
  policy_id: z.string(),
  policy_version: z.number().int().positive(),
  lane: z.enum(PRIORITY_LANES),
  rank_score: z.number(),
  matched_rule: z.string(),
  factors: DecisionFactorsSchema,
  lifecycle: z.enum(LIFECYCLE_BUCKETS),
  confidence: z.enum(CONTEXT_CONFIDENCES),
  owner: z.string().nullable(),
  due_at: z.string().nullable(),
  recommended_action: RecommendedActionSchema,
  explanation: z.array(z.string()),
  computed_at: z.string(),
});
export type DecisionPacket = z.infer<typeof DecisionPacketSchema>;

export interface PolicyCondition {
  always?: true;
  factor?: FactorKey;
  in?: string[];
  all?: PolicyCondition[];
  any?: PolicyCondition[];
  not?: PolicyCondition;
}

const conditionSchema: z.ZodType<PolicyCondition> = z.lazy(() =>
  z.union([
    z.object({ always: z.literal(true) }),
    z.object({ factor: z.enum(FACTOR_KEYS), in: z.array(z.string()).min(1) }),
    z.object({ all: z.array(conditionSchema).min(1) }),
    z.object({ any: z.array(conditionSchema).min(1) }),
    z.object({ not: conditionSchema }),
  ]),
);

export const PolicyRuleSchema = z.object({
  id: z.string().min(1),
  lane: z.enum(PRIORITY_LANES),
  when: conditionSchema,
});

export const DecisionPolicySchema = z.object({
  id: z.string().min(1),
  version: z.number().int().positive(),
  lanes: z
    .array(
      z.object({
        id: z.enum(PRIORITY_LANES),
        label: z.string(),
        sla_hours: z.number().int().positive().nullable(),
      }),
    )
    .min(1),
  buckets: z.object({
    epss_high: z.number().min(0).max(1),
    epss_medium: z.number().min(0).max(1),
  }),
  points: z.record(z.enum(FACTOR_KEYS), z.record(z.string(), z.number())),
  rules: z.array(PolicyRuleSchema).min(1),
});
export type DecisionPolicy = {
  id: string;
  version: number;
  lanes: Array<{ id: PriorityLane; label: string; sla_hours: number | null }>;
  buckets: { epss_high: number; epss_medium: number };
  points: Partial<Record<FactorKey, Record<string, number>>>;
  rules: Array<{ id: string; lane: PriorityLane; when: PolicyCondition }>;
};

export const DEFAULT_DECISION_POLICY: DecisionPolicy = {
  id: "default",
  version: 1,
  lanes: [
    { id: "act_now", label: "Act now", sla_hours: 24 },
    { id: "fix_now", label: "Fix now", sla_hours: 336 },
    { id: "verify", label: "Verify", sla_hours: 168 },
    { id: "validate", label: "Validate", sla_hours: 72 },
    { id: "plan", label: "Plan", sla_hours: 720 },
    { id: "monitor", label: "Monitor", sla_hours: null },
    { id: "accept", label: "Accept", sla_hours: null },
  ],
  buckets: { epss_high: 0.5, epss_medium: 0.1 },
  points: {
    severity: { critical: 100, high: 70, medium: 40, low: 15, info: 5, unscored: 0 },
    confidence: { high: 10, medium: 5, low: -10, unknown: 0 },
    "exploitability.kev": { yes: 80, no: 0, unknown: 0 },
    "exploitability.epss": { high: 40, medium: 20, low: 5, unknown: 0 },
    exposure: { internet: 50, authenticated: 30, internal: 15, privileged: 10, unknown: 0 },
    reachability: { reachable: 40, unreachable: -20, unknown: 0 },
    environment: { prod: 10, staging: 5, dev: 0, test: 0, unknown: 0 },
    criticality: { critical: 40, high: 25, medium: 10, low: 0, unknown: 0 },
    fix: { fixed_available: 10, patch_available: 5, no_fix_known: 0, unknown: 0 },
    lifecycle: { active: 0, verify: 0, done: 0, accepted: 0 },
    time_sensitivity: { secret: 30, none: 0 },
    detector_trust: { trusted: 10, neutral: 0, poor: -20, unknown: 0 },
  },
  rules: [
    { id: "done", lane: "accept", when: { factor: "lifecycle", in: ["done"] } },
    { id: "accepted", lane: "accept", when: { factor: "lifecycle", in: ["accepted"] } },
    {
      id: "act-kev-exposed",
      lane: "act_now",
      when: {
        all: [
          { factor: "exploitability.kev", in: ["yes"] },
          {
            any: [
              { factor: "exposure", in: ["internet", "authenticated"] },
              { factor: "criticality", in: ["critical", "high"] },
              { factor: "reachability", in: ["reachable"] },
            ],
          },
        ],
      },
    },
    {
      id: "act-secret-prod",
      lane: "act_now",
      when: {
        all: [
          { factor: "time_sensitivity", in: ["secret"] },
          { factor: "environment", in: ["prod"] },
        ],
      },
    },
    {
      id: "validate-low-confidence",
      lane: "validate",
      when: {
        any: [
          { factor: "confidence", in: ["low", "unknown"] },
          { factor: "severity", in: ["unscored"] },
          { factor: "detector_trust", in: ["poor"] },
        ],
      },
    },
    { id: "verify-ready", lane: "verify", when: { factor: "lifecycle", in: ["verify"] } },
    {
      id: "fix-exposed-important",
      lane: "fix_now",
      when: {
        all: [
          { factor: "severity", in: ["critical", "high"] },
          {
            any: [
              { factor: "exposure", in: ["internet", "authenticated"] },
              { factor: "reachability", in: ["reachable"] },
              { factor: "criticality", in: ["critical", "high"] },
              { factor: "exploitability.kev", in: ["yes"] },
              { factor: "environment", in: ["prod"] },
            ],
          },
        ],
      },
    },
    {
      id: "plan-important",
      lane: "plan",
      when: {
        any: [
          { factor: "severity", in: ["critical", "high"] },
          {
            all: [
              { factor: "severity", in: ["medium"] },
              {
                any: [
                  { factor: "exposure", in: ["internet", "authenticated"] },
                  { factor: "reachability", in: ["reachable"] },
                  { factor: "criticality", in: ["critical", "high"] },
                ],
              },
            ],
          },
        ],
      },
    },
    { id: "monitor-default", lane: "monitor", when: { always: true } },
  ],
};

export type FactorBuckets = Partial<Record<FactorKey, string>>;

function allFactorKeys(policy?: DecisionPolicy): FactorKey[] {
  const keys = new Set<FactorKey>(FACTOR_KEYS);
  for (const key of Object.keys(policy?.points ?? {})) keys.add(key as FactorKey);
  return [...keys];
}

function factorBucket(buckets: FactorBuckets, key: FactorKey): string {
  return buckets[key] ?? "unknown";
}

function conditionMatches(condition: PolicyCondition, buckets: FactorBuckets): boolean {
  if (condition.always) return true;
  if (condition.factor && condition.in) {
    return condition.in.includes(factorBucket(buckets, condition.factor));
  }
  if (condition.all) return condition.all.every((entry) => conditionMatches(entry, buckets));
  if (condition.any) return condition.any.some((entry) => conditionMatches(entry, buckets));
  if (condition.not) return !conditionMatches(condition.not, buckets);
  return false;
}

function describeCondition(condition: PolicyCondition, buckets: FactorBuckets): string {
  if (condition.always) return "always";
  if (condition.factor && condition.in) {
    return `${condition.factor} ${factorBucket(buckets, condition.factor)} in [${condition.in.join(", ")}]`;
  }
  if (condition.all) return condition.all.map((entry) => describeCondition(entry, buckets)).join(" AND ");
  if (condition.any) return condition.any.map((entry) => `(${describeCondition(entry, buckets)})`).join(" OR ");
  if (condition.not) return `NOT (${describeCondition(condition.not, buckets)})`;
  return "false";
}

export interface PolicyEvaluation {
  lane: PriorityLane;
  matched_rule: string;
  rank_score: number;
  points_breakdown: Array<{ factor: FactorKey; bucket: string; points: number }>;
  explanation: string[];
}

export function evaluatePolicy(buckets: FactorBuckets, policy: DecisionPolicy): PolicyEvaluation {
  const rule = policy.rules.find((entry) => conditionMatches(entry.when, buckets));
  const matched = rule ?? { id: "fallback", lane: "monitor" as PriorityLane };

  const breakdown: Array<{ factor: FactorKey; bucket: string; points: number }> = [];
  let score = 0;
  for (const factor of allFactorKeys(policy)) {
    const bucket = factorBucket(buckets, factor);
    const points = policy.points[factor]?.[bucket] ?? 0;
    breakdown.push({ factor, bucket, points });
    score += points;
  }

  const explanation: string[] = [];
  if (rule) {
    explanation.push(
      `Lane ${rule.lane}: matched rule ${rule.id} (${describeCondition(rule.when, buckets)})`,
    );
  } else {
    explanation.push("Lane monitor: no policy rule matched; defaulted to monitor");
  }
  const knownBreakdown = breakdown.filter((entry) => entry.points !== 0);
  if (knownBreakdown.length) {
    explanation.push(
      `Priority points ${score}: ${knownBreakdown
        .map((entry) => `${entry.factor} ${entry.bucket} ${entry.points > 0 ? "+" : ""}${entry.points}`)
        .join("; ")}`,
    );
  }
  const unknown = breakdown.filter((entry) => entry.bucket === "unknown").map((entry) => entry.factor);
  if (unknown.length) {
    explanation.push(`Unknown factors: ${unknown.join(", ")} (not treated as low)`);
  }

  return {
    lane: matched.lane,
    matched_rule: matched.id,
    rank_score: score,
    points_breakdown: breakdown,
    explanation,
  };
}

export function laneSlaHours(policy: DecisionPolicy, lane: PriorityLane): number | null {
  return policy.lanes.find((entry) => entry.id === lane)?.sla_hours ?? null;
}

export function laneOrder(policy: DecisionPolicy): Record<PriorityLane, number> {
  const order = {} as Record<PriorityLane, number>;
  policy.lanes.forEach((entry, index) => {
    order[entry.id] = index;
  });
  return order;
}

export function packetConfidence(input: {
  sourceConfidence: ContextConfidence;
  severityUnscored: boolean;
  trust: string;
  exposure: string;
  reachability: string;
  criticality: string;
}): ContextConfidence {
  let result = input.sourceConfidence;
  if (input.severityUnscored || input.trust === "poor") return "low";
  if (input.exposure === "unknown" || input.reachability === "unknown" || input.criticality === "unknown") {
    if (result === "high" || result === "unknown") result = "medium";
    else if (result === "medium") result = "medium";
  }
  if (input.sourceConfidence === "unknown") return "unknown";
  return result;
}
