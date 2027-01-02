import { randomUUID } from "node:crypto";
import { and, desc, eq, inArray, isNull } from "drizzle-orm";
import {
  DEFAULT_DECISION_POLICY,
  aggregateAdvisoryIds,
  aggregateLifecycle,
  aggregateSeverity,
  aggregateTimeSensitivity,
  deriveFixMetadata,
  evaluatePolicy,
  extractAdvisoryIds,
  laneSlaHours,
  type DecisionFactors,
  type DecisionPacket,
  type DecisionPolicy,
  type RecommendedAction,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import {
  campaigns,
  decisionPacketHistory,
  decisionPackets,
  findings,
  intelIndicators,
  intelSyncs,
  labels,
  targetLabels,
  targets,
  vulnerabilityContext,
  vulnerabilities,
  type JsonRecord,
} from "@/db/schema";
import {
  computePacketConfidence,
  deriveFactors,
  factorBuckets,
  type FactorIntel,
  type FactorMember,
  type FactorTarget,
  type TrustResolver,
} from "./factors";

function toFactorMember(row: typeof findings.$inferSelect): FactorMember {
  return {
    id: row.id,
    severity: row.severity,
    status: row.status,
    verificationStatus: row.verificationStatus,
    detectionState: row.detectionState,
    confidence: row.confidence,
    category: row.category,
    title: row.title,
    cwe: row.cwe,
    advisory_ids: row.advisoryIds,
    fix: (row.fix ?? null) as FactorMember["fix"],
    evidence: (row.evidence ?? null) as Record<string, unknown> | null,
    remediation: (row.remediation ?? null) as Record<string, unknown> | null,
    sourceMetadata: (row.sourceMetadata ?? null) as Record<string, unknown> | null,
    riskAcceptedUntil: null,
    tool: row.tool,
    ruleId: row.ruleId,
  };
}

async function loadIntel(advisoryIds: string[]): Promise<FactorIntel> {
  const db = getDb();
  const cves = advisoryIds.filter((id) => /^CVE-/i.test(id));
  const [rows, syncs] = await Promise.all([
    cves.length
      ? db
          .select()
          .from(intelIndicators)
          .where(and(inArray(intelIndicators.identifier, cves), inArray(intelIndicators.source, ["kev", "epss"])))
      : Promise.resolve([]),
    db.select().from(intelSyncs),
  ]);
  const kev = new Map<string, typeof intelIndicators.$inferSelect>();
  const epss = new Map<string, typeof intelIndicators.$inferSelect>();
  for (const row of rows) {
    if (row.source === "kev") kev.set(row.identifier.toUpperCase(), row);
    if (row.source === "epss") epss.set(row.identifier.toUpperCase(), row);
  }
  const kevSyncRow = syncs.find((row) => row.source === "kev");
  const epssSyncRow = syncs.find((row) => row.source === "epss");
  const normalizeSync = (row: typeof intelSyncs.$inferSelect | undefined) =>
    row
      ? {
          as_of_date: row.asOfDate ?? row.lastSuccessAt.toISOString().slice(0, 10),
          last_success_at: row.lastSuccessAt.toISOString(),
        }
      : null;
  return {
    kev,
    epss,
    kevSync: normalizeSync(kevSyncRow),
    epssSync: normalizeSync(epssSyncRow),
  };
}

export function serializePacket(row: typeof decisionPackets.$inferSelect): DecisionPacket {
  return {
    vulnerability_id: row.vulnerabilityId,
    policy_id: row.policyId,
    policy_version: row.policyVersion,
    lane: row.lane,
    rank_score: row.rankScore,
    matched_rule: row.matchedRule,
    factors: row.factors as unknown as DecisionFactors,
    lifecycle: row.lifecycle,
    confidence: row.confidence,
    owner: row.owner ?? null,
    due_at: row.dueAt ? row.dueAt.toISOString() : null,
    recommended_action: row.recommendedAction as unknown as RecommendedAction,
    explanation: row.explanation ?? [],
    computed_at: row.computedAt.toISOString(),
  };
}

export function recommendedActionFor(input: {
  lane: string;
  lifecycle: string;
  title: string;
  members: FactorMember[];
  policy: DecisionPolicy;
}): RecommendedAction {
  const { lane, lifecycle, title, members } = input;
  if (lifecycle === "done" || lifecycle === "accepted" || lane === "accept") {
    return { type: "none", summary: "No action required in the active queue" };
  }
  if (lane === "verify") {
    return {
      type: "verify_fix",
      summary: "Verify the fix using a complete run that covers the affected subject",
      details: { requires_coverage: true },
    };
  }
  if (lane === "validate") {
    return { type: "validate_finding", summary: "Confirm the finding is valid — severity or confidence is missing or low" };
  }
  if (lane === "monitor") {
    return { type: "monitor", summary: "Monitor; policy does not require immediate remediation" };
  }

  const fix = deriveFixMetadata(members);
  if (fix.package && fix.versions.length) {
    return {
      type: "upgrade_dependency",
      summary: `Upgrade ${fix.package}${fix.installedVersions[0] ? ` from ${fix.installedVersions[0]}` : ""} to ${
        fix.versions.join(" or ")
      }`,
      details: {
        package: fix.package,
        ecosystem: fix.ecosystem,
        purl: fix.purl,
        from_versions: fix.installedVersions,
        to_versions: fix.versions,
      },
    };
  }
  const timeSensitivity = aggregateTimeSensitivity(members);
  if (timeSensitivity === "secret") {
    return {
      type: "rotate_secret",
      summary: "Rotate the exposed credential and remove it from source control",
      details: { secret_handling: "Never copy secret values into plans or notes" },
    };
  }
  for (const member of members) {
    const remediation = member.remediation ?? {};
    if (typeof remediation.strategy === "string" && remediation.strategy.trim()) {
      return {
        type: "patch_code",
        summary: remediation.strategy.trim().slice(0, 500),
        details: { source: "remediation.strategy" },
      };
    }
    if (Array.isArray(remediation.code_changes) && remediation.code_changes.length) {
      return {
        type: "patch_code",
        summary: `Apply the recorded code change for ${title}`,
        details: { source: "remediation.code_changes" },
      };
    }
  }
  return {
    type: "investigate",
    summary: "Investigate this finding and record a remediation plan",
    details: { reason: "No structured fix metadata yet" },
  };
}

export interface ComputedPacket {
  packet: DecisionPacket;
  factors: DecisionFactors;
}

export async function computePacket(
  vulnerabilityId: string,
  options: { policy?: DecisionPolicy; trustResolver?: TrustResolver; now?: Date } = {},
): Promise<DecisionPacket | null> {
  const db = getDb();
  const now = options.now ?? new Date();
  const vulnRows = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, vulnerabilityId)).limit(1);
  const vulnerability = vulnRows[0];
  if (!vulnerability) return null;

  if (vulnerability.mergedIntoId) {
    await db.delete(decisionPackets).where(eq(decisionPackets.vulnerabilityId, vulnerabilityId));
    return null;
  }

  const [memberRows, targetRows, labelRows, contextRows] = await Promise.all([
    db.select().from(findings).where(eq(findings.vulnerabilityId, vulnerability.id)),
    db.select().from(targets).where(eq(targets.id, vulnerability.targetId)).limit(1),
    db
      .select({ name: labels.name })
      .from(targetLabels)
      .innerJoin(labels, eq(targetLabels.labelId, labels.id))
      .where(eq(targetLabels.targetId, vulnerability.targetId)),
    db.select().from(vulnerabilityContext).where(eq(vulnerabilityContext.vulnerabilityId, vulnerability.id)).limit(1),
  ]);
  const contextRow = contextRows[0] ?? null;
  const target = targetRows[0];
  if (!target) return null;
  const members = memberRows.map(toFactorMember);
  const advisoryIds = aggregateAdvisoryIds(members);
  const intel = await loadIntel(advisoryIds);
  const policy = options.policy ?? (await getActivePolicySafe());
  const { getTrustResolver } = await import("@/lib/trust/service");
  const trustResolver = options.trustResolver ?? (await getTrustResolver());
  const labelNames = labelRows.map((row) => row.name);
  const targetForFactors: FactorTarget = {
    criticality: target.criticality,
    owner: target.owner,
    environment: target.environment,
    kind: target.kind,
  };

  const derived = deriveFactors({
    vulnerability: { id: vulnerability.id, title: vulnerability.title },
    members,
    target: targetForFactors,
    labels: labelNames,
    context: contextRow
      ? {
          exposure: contextRow.exposure,
          environment: contextRow.environment,
          reachability: contextRow.reachability,
          dependencyScope: contextRow.dependencyScope,
          method: contextRow.method,
          source: contextRow.source,
          confidence: contextRow.confidence,
          updatedAt: contextRow.updatedAt,
        }
      : null,
    intel,
    policy,
    trust: trustResolver,
  });
  const buckets = factorBuckets(derived.factors);
  const evaluation = evaluatePolicy(buckets, policy);
  const severity = aggregateSeverity(members);
  const lifecycle = aggregateLifecycle(members, now);
  const confidence = computePacketConfidence({ members, factors: derived.factors });
  const sla = laneSlaHours(policy, evaluation.lane);
  const dueAt = sla ? new Date(now.getTime() + sla * 3600_000) : null;
  const recommended = recommendedActionFor({
    lane: evaluation.lane,
    lifecycle,
    title: vulnerability.title,
    members,
    policy,
  });

  const explanation = [
    ...evaluation.explanation,
    `Detection ${severity.severity}; lifecycle ${lifecycle}; confidence ${confidence}`,
  ];
  if (derived.factors.detector_trust.detail) {
    explanation.push(`Detector trust: ${derived.factors.detector_trust.detail}`);
  }

  const stored = {
    vulnerabilityId: vulnerability.id,
    policyId: policy.id,
    policyVersion: policy.version,
    lane: evaluation.lane,
    rankScore: evaluation.rank_score,
    matchedRule: evaluation.matched_rule,
    factors: derived.factors as unknown as JsonRecord,
    lifecycle,
    confidence,
    owner: derived.owner,
    dueAt,
    recommendedAction: recommended as unknown as JsonRecord,
    explanation,
    computedAt: now,
  };
  await db
    .insert(decisionPackets)
    .values(stored)
    .onConflictDoUpdate({ target: decisionPackets.vulnerabilityId, set: stored });

  const latestHistory = await db
    .select()
    .from(decisionPacketHistory)
    .where(eq(decisionPacketHistory.vulnerabilityId, vulnerability.id))
    .orderBy(desc(decisionPacketHistory.computedAt))
    .limit(1);
  const previous = latestHistory[0];
  const factorsJson = JSON.stringify(stored.factors);
  if (
    !previous ||
    previous.policyId !== stored.policyId ||
    previous.policyVersion !== stored.policyVersion ||
    previous.lane !== stored.lane ||
    previous.rankScore !== stored.rankScore ||
    previous.lifecycle !== stored.lifecycle ||
    previous.confidence !== stored.confidence ||
    JSON.stringify(previous.factors) !== factorsJson
  ) {
    await db.insert(decisionPacketHistory).values({
      id: randomUUID(),
      vulnerabilityId: vulnerability.id,
      policyId: stored.policyId,
      policyVersion: stored.policyVersion,
      lane: stored.lane,
      rankScore: stored.rankScore,
      factors: stored.factors,
      lifecycle: stored.lifecycle,
      confidence: stored.confidence,
      computedAt: now,
    });
  }

  return {
    vulnerability_id: vulnerability.id,
    policy_id: policy.id,
    policy_version: policy.version,
    lane: evaluation.lane,
    rank_score: evaluation.rank_score,
    matched_rule: evaluation.matched_rule,
    factors: derived.factors,
    lifecycle,
    confidence,
    owner: derived.owner,
    due_at: dueAt ? dueAt.toISOString() : null,
    recommended_action: recommended,
    explanation,
    computed_at: now.toISOString(),
  };
}

async function getActivePolicySafe(): Promise<DecisionPolicy> {
  const { getActivePolicy } = await import("./policy");
  return getActivePolicy();
}

export async function recomputeVulnerabilities(ids: string[]): Promise<void> {
  const unique = [...new Set(ids.filter(Boolean))];
  if (!unique.length) return;
  const { getActivePolicy } = await import("./policy");
  const { getTrustResolver } = await import("@/lib/trust/service");
  const [policy, trustResolver] = await Promise.all([getActivePolicy(), getTrustResolver()]);
  for (const id of unique) {
    await computePacket(id, { policy, trustResolver });
  }
}

export async function recomputeAllPackets(): Promise<number> {
  const db = getDb();
  const { getActivePolicy } = await import("./policy");
  const { getTrustResolver } = await import("@/lib/trust/service");
  const [policy, trustResolver] = await Promise.all([getActivePolicy(), getTrustResolver()]);
  const rows = await db
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(isNull(vulnerabilities.mergedIntoId));
  for (const row of rows) {
    await computePacket(row.id, { policy, trustResolver });
  }
  return rows.length;
}

export async function recomputeVulnerabilitiesForTarget(targetId: string): Promise<void> {
  const db = getDb();
  const rows = await db
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(and(eq(vulnerabilities.targetId, targetId), isNull(vulnerabilities.mergedIntoId)));
  await recomputeVulnerabilities(rows.map((row) => row.id));
}

export async function recomputeVulnerabilityForFinding(findingId: string): Promise<void> {
  const db = getDb();
  const rows = await db
    .select({ vulnerabilityId: findings.vulnerabilityId })
    .from(findings)
    .where(eq(findings.id, findingId))
    .limit(1);
  const id = rows[0]?.vulnerabilityId;
  if (id) await recomputeVulnerabilities([id]);
}

export async function getPacket(vulnerabilityId: string): Promise<DecisionPacket | null> {
  const db = getDb();
  const rows = await db
    .select()
    .from(decisionPackets)
    .where(eq(decisionPackets.vulnerabilityId, vulnerabilityId))
    .limit(1);
  return rows[0] ? serializePacket(rows[0]) : null;
}

export function findingAdvisoryIds(row: typeof findings.$inferSelect): string[] {
  return extractAdvisoryIds({
    advisory_ids: row.advisoryIds,
    evidence: (row.evidence ?? undefined) as Record<string, unknown> | undefined,
    sourceMetadata: (row.sourceMetadata ?? undefined) as Record<string, unknown> | undefined,
  });
}
