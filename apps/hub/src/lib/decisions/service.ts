import { and, asc, count, desc, eq, inArray, isNull, sql } from "drizzle-orm";
import {
  PRIORITY_LANES,
  SEVERITY_RANK,
  type DecisionPacket,
  type PriorityLane,
  type Severity,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import {
  campaigns,
  decisionPackets,
  findings,
  remediationPlans,
  rootCauseClusterVulnerabilities,
  rootCauseClusters,
  vulnerabilityContext,
  vulnerabilityEvents,
  vulnerabilities,
  targets,
} from "@/db/schema";
import { getPacket, serializePacket } from "./packets";
import type { QueueFilters } from "./filters";

const LANE_ORDER_SQL = sql`CASE ${decisionPackets.lane}
  WHEN 'act_now' THEN 0
  WHEN 'fix_now' THEN 1
  WHEN 'verify' THEN 2
  WHEN 'validate' THEN 3
  WHEN 'plan' THEN 4
  WHEN 'monitor' THEN 5
  ELSE 6 END`;

function queueConditions(filters: QueueFilters) {
  const conditions = [isNull(vulnerabilities.mergedIntoId)];
  conditions.push(eq(campaigns.slug, filters.campaign));
  if (filters.target) conditions.push(eq(targets.slug, filters.target));
  if (filters.lanes?.length) conditions.push(inArray(decisionPackets.lane, filters.lanes));
  else if (!filters.includeAccept) conditions.push(sql`${decisionPackets.lane} <> 'accept'`);
  if (filters.owner) conditions.push(eq(decisionPackets.owner, filters.owner));
  if (filters.criticality) {
    conditions.push(sql`${decisionPackets.factors}->'criticality'->>'bucket' = ${filters.criticality}`);
  }
  if (filters.environment) {
    conditions.push(sql`${decisionPackets.factors}->'environment'->>'bucket' = ${filters.environment}`);
  }
  if (filters.labels?.length) {
    const labelList = sql.join(
      filters.labels.map((label) => sql`${label}`),
      sql`, `,
    );
    conditions.push(
      sql`EXISTS (
        SELECT 1 FROM target_labels tl
        JOIN labels l ON l.id = tl.label_id
        WHERE tl.target_id = ${vulnerabilities.targetId} AND l.name IN (${labelList})
      )`,
    );
  }
  return conditions;
}

export interface QueueMemberSummary {
  id: string;
  title: string;
  severity: Severity;
  tool: string;
  status: string;
  verificationStatus: string;
  detectionState: string;
  location: unknown;
  assets: unknown;
  sourceFingerprint: string | null;
}

export async function listQueue(filters: QueueFilters) {
  const db = getDb();
  const conditions = queueConditions(filters);
  const where = and(...conditions);
  const offset = (filters.page - 1) * filters.pageSize;

  const rows = await db
    .select({
      vulnerability: vulnerabilities,
      packet: decisionPackets,
      target: targets,
      campaign: campaigns,
    })
    .from(vulnerabilities)
    .innerJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(where)
    .orderBy(
      LANE_ORDER_SQL,
      desc(decisionPackets.rankScore),
      sql`${decisionPackets.dueAt} ASC NULLS LAST`,
      asc(vulnerabilities.createdAt),
      asc(vulnerabilities.id),
    )
    .limit(filters.pageSize)
    .offset(offset);

  const totalRows = await db
    .select({ value: count() })
    .from(vulnerabilities)
    .innerJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(where);
  const total = Number(totalRows[0]?.value ?? 0);

  const vulnIds = rows.map((row) => row.vulnerability.id);
  const memberRows = vulnIds.length
    ? await db.select().from(findings).where(inArray(findings.vulnerabilityId, vulnIds))
    : [];
  const membersByVuln = new Map<string, typeof memberRows>();
  for (const member of memberRows) {
    const list = membersByVuln.get(member.vulnerabilityId) ?? [];
    list.push(member);
    membersByVuln.set(member.vulnerabilityId, list);
  }

  const items = rows.map((row) => {
    const members = (membersByVuln.get(row.vulnerability.id) ?? []).sort((a, b) => {
      const severityDiff = (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0);
      if (severityDiff !== 0) return severityDiff;
      return a.createdAt.getTime() - b.createdAt.getTime();
    });
    const primary = members[0] ?? null;
    const summaries: QueueMemberSummary[] = members.map((member) => ({
      id: member.id,
      title: member.title,
      severity: member.severity,
      tool: member.tool,
      status: member.status,
      verificationStatus: member.verificationStatus,
      detectionState: member.detectionState,
      location: member.location,
      assets: member.assets,
      sourceFingerprint: member.sourceFingerprint,
    }));
    const packet = serializePacket(row.packet);
    return {
      id: row.vulnerability.id,
      title: row.vulnerability.title,
      severity: packet.factors.severity.bucket,
      cwe: row.vulnerability.cwe,
      primaryCwe: row.vulnerability.primaryCwe,
      subjectKey: row.vulnerability.subjectKey,
      createdAt: row.vulnerability.createdAt,
      updatedAt: row.vulnerability.updatedAt,
      target: {
        slug: row.target.slug,
        name: row.target.name,
        kind: row.target.kind,
        criticality: row.target.criticality,
        owner: row.target.owner,
        environment: row.target.environment,
      },
      campaign: { slug: row.campaign.slug, name: row.campaign.name },
      packet,
      lifecycle: packet.lifecycle,
      memberCount: members.length,
      primaryFindingId: primary?.id ?? null,
      primaryLocation: primary?.location ?? row.vulnerability.location,
      members: summaries,
      lanes: PRIORITY_LANES,
    };
  });

  return {
    items,
    total,
    page: filters.page,
    pageSize: filters.pageSize,
    lanes: PRIORITY_LANES,
  };
}

export async function resolveRootVulnerabilityId(id: string): Promise<string> {
  const db = getDb();
  let current = id;
  for (let depth = 0; depth < 10; depth += 1) {
    const rows = await db
      .select({ id: vulnerabilities.id, mergedIntoId: vulnerabilities.mergedIntoId })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.id, current))
      .limit(1);
    const row = rows[0];
    if (!row) return current;
    if (!row.mergedIntoId) return row.id;
    current = row.mergedIntoId;
  }
  return current;
}

export async function getVulnerabilityPacket(id: string): Promise<DecisionPacket | null> {
  return getPacket(await resolveRootVulnerabilityId(id));
}

export async function getVulnerabilityDetail(requestedId: string) {
  const db = getDb();
  const id = await resolveRootVulnerabilityId(requestedId);
  const rows = await db
    .select({
      vulnerability: vulnerabilities,
      target: targets,
      campaign: campaigns,
    })
    .from(vulnerabilities)
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(eq(vulnerabilities.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) return null;

  const [members, packetRow, mergedFrom, packet, contextRows, planRows, clusterRows] = await Promise.all([
    db.select().from(findings).where(eq(findings.vulnerabilityId, id)).orderBy(asc(findings.createdAt)),
    db.select().from(decisionPackets).where(eq(decisionPackets.vulnerabilityId, id)).limit(1),
    db
      .select({ id: vulnerabilities.id, title: vulnerabilities.title })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.mergedIntoId, id)),
    getPacket(id),
    db.select().from(vulnerabilityContext).where(eq(vulnerabilityContext.vulnerabilityId, id)).limit(1),
    db.select().from(remediationPlans).where(eq(remediationPlans.vulnerabilityId, id)).orderBy(asc(remediationPlans.createdAt)),
    db
      .select({ cluster: rootCauseClusters })
      .from(rootCauseClusterVulnerabilities)
      .innerJoin(rootCauseClusters, eq(rootCauseClusterVulnerabilities.clusterId, rootCauseClusters.id))
      .where(eq(rootCauseClusterVulnerabilities.vulnerabilityId, id)),
  ]);
  const contextRow = contextRows[0] ?? null;

  const eventVulnIds = [id, ...mergedFrom.map((entry) => entry.id)];
  const events = await db
    .select()
    .from(vulnerabilityEvents)
    .where(inArray(vulnerabilityEvents.vulnerabilityId, eventVulnIds))
    .orderBy(desc(vulnerabilityEvents.createdAt))
    .limit(200);

  return {
    ...row.vulnerability,
    requested_id: requestedId,
    target: row.target,
    campaign: row.campaign,
    packet: packet ?? (packetRow[0] ? serializePacket(packetRow[0]) : null),
    members: members.map((member) => ({
      id: member.id,
      title: member.title,
      description: member.description,
      severity: member.severity,
      confidence: member.confidence,
      category: member.category,
      cwe: member.cwe,
      advisoryIds: member.advisoryIds,
      ruleId: member.ruleId,
      tool: member.tool,
      sourceFingerprint: member.sourceFingerprint,
      sourceId: member.sourceId,
      status: member.status,
      verificationStatus: member.verificationStatus,
      detectionState: member.detectionState,
      location: member.location,
      assets: member.assets,
      remediation: member.remediation,
      fix: member.fix,
      evidence: member.evidence,
      sourceMetadata: member.sourceMetadata,
      firstSeenRunId: member.firstSeenRunId,
      lastSeenRunId: member.lastSeenRunId,
      lastSeenAt: member.lastSeenAt,
      createdAt: member.createdAt,
      updatedAt: member.updatedAt,
    })),
    merged_from: mergedFrom,
    events,
    context: contextRow
      ? {
          exposure: contextRow.exposure,
          environment: contextRow.environment,
          reachability: contextRow.reachability,
          dependency_scope: contextRow.dependencyScope,
          method: contextRow.method,
          source: contextRow.source,
          confidence: contextRow.confidence,
          note: contextRow.note,
          updated_at: contextRow.updatedAt,
          updated_by: contextRow.updatedByLabel,
        }
      : null,
    remediation_plans: planRows.map((plan) => ({
      id: plan.id,
      action_type: plan.actionType,
      status: plan.status,
      summary: plan.summary,
      action: plan.action,
      validation: plan.validation,
      rollback: plan.rollback,
      estimated_effort: plan.estimatedEffort,
      breaking_risk: plan.breakingRisk,
      owner: plan.owner,
      actual_effort_minutes: plan.actualEffortMinutes,
      created_at: plan.createdAt,
      updated_at: plan.updatedAt,
    })),
    clusters: clusterRows.map((entry) => ({
      id: entry.cluster.id,
      title: entry.cluster.title,
      weakness_cwe: entry.cluster.weaknessCwe,
      owner: entry.cluster.owner,
    })),
    coverage: null,
  };
}

export function laneLabel(lane: PriorityLane): string {
  return lane
    .split("_")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export async function findingVulnerabilityId(findingId: string): Promise<string | null> {
  const db = getDb();
  const rows = await db
    .select({ vulnerabilityId: findings.vulnerabilityId })
    .from(findings)
    .where(eq(findings.id, findingId))
    .limit(1);
  return rows[0]?.vulnerabilityId ?? null;
}

export async function listPolicySummary() {
  const { getActivePolicy } = await import("./policy");
  const policy = await getActivePolicy();
  return policy;
}

export async function getQueueLaneCounts(filters: QueueFilters): Promise<Record<string, number>> {
  const db = getDb();
  const conditions = queueConditions(filters);
  const rows = await db
    .select({ lane: decisionPackets.lane, total: count() })
    .from(vulnerabilities)
    .innerJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(and(...conditions))
    .groupBy(decisionPackets.lane);
  const counts: Record<string, number> = {};
  for (const lane of PRIORITY_LANES) counts[lane] = 0;
  for (const row of rows) counts[row.lane] = Number(row.total);
  return counts;
}
