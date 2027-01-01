import { randomUUID } from "node:crypto";
import { and, count, eq, inArray, isNull, ne } from "drizzle-orm";
import { normalizeText } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import { ApiError } from "@/lib/http";
import {
  campaigns,
  decisionPackets,
  findings,
  rootCauseClusterVulnerabilities,
  rootCauseClusters,
  targets,
  vulnerabilities,
} from "@/db/schema";
import { createPlan, listPlans } from "./plans";

export interface ClusterListFilters {
  target?: string;
  campaign?: string;
}

export async function listClusters(filters: ClusterListFilters = {}) {
  const db = getDb();
  const conditions = [];
  if (filters.target) conditions.push(eq(targets.slug, filters.target));
  if (filters.campaign) conditions.push(eq(campaigns.slug, filters.campaign));
  const rows = await db
    .select({
      cluster: rootCauseClusters,
      target: targets,
      campaign: campaigns,
    })
    .from(rootCauseClusters)
    .innerJoin(targets, eq(rootCauseClusters.targetId, targets.id))
    .innerJoin(campaigns, eq(rootCauseClusters.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined);
  const counts = await db
    .select({ clusterId: rootCauseClusterVulnerabilities.clusterId, total: count() })
    .from(rootCauseClusterVulnerabilities)
    .groupBy(rootCauseClusterVulnerabilities.clusterId);
  const countByCluster = new Map(counts.map((row) => [row.clusterId, Number(row.total)]));
  return rows.map((row) => ({
    id: row.cluster.id,
    title: row.cluster.title,
    weakness_cwe: row.cluster.weaknessCwe,
    owner: row.cluster.owner,
    target: row.target.slug,
    campaign: row.campaign.slug,
    vulnerability_count: countByCluster.get(row.cluster.id) ?? 0,
    created_at: row.cluster.createdAt,
    updated_at: row.cluster.updatedAt,
  }));
}

export async function getCluster(id: string) {
  const db = getDb();
  const rows = await db
    .select({
      cluster: rootCauseClusters,
      target: targets,
      campaign: campaigns,
    })
    .from(rootCauseClusters)
    .innerJoin(targets, eq(rootCauseClusters.targetId, targets.id))
    .innerJoin(campaigns, eq(rootCauseClusters.campaignId, campaigns.id))
    .where(eq(rootCauseClusters.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) throw new ApiError(404, "cluster_not_found", "Cluster not found");
  const members = await db
    .select({
      vulnerability: vulnerabilities,
      packet: decisionPackets,
    })
    .from(rootCauseClusterVulnerabilities)
    .innerJoin(vulnerabilities, eq(rootCauseClusterVulnerabilities.vulnerabilityId, vulnerabilities.id))
    .leftJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .where(eq(rootCauseClusterVulnerabilities.clusterId, id));
  return {
    id: row.cluster.id,
    title: row.cluster.title,
    weakness_cwe: row.cluster.weaknessCwe,
    owner: row.cluster.owner,
    target: { slug: row.target.slug, id: row.target.id },
    campaign: { slug: row.campaign.slug, id: row.campaign.id },
    created_at: row.cluster.createdAt,
    updated_at: row.cluster.updatedAt,
    vulnerabilities: members.map((member) => ({
      id: member.vulnerability.id,
      title: member.vulnerability.title,
      subject_key: member.vulnerability.subjectKey,
      lane: member.packet?.lane ?? null,
      severity: (member.packet?.factors as Record<string, { bucket?: string }> | null)?.severity?.bucket ?? null,
    })),
  };
}

export async function createCluster(
  actor: Actor,
  input: { target: string; campaign?: string; title: string; weakness_cwe?: string; owner?: string },
) {
  const db = getDb();
  const targetRows = await db.select().from(targets).where(eq(targets.slug, input.target)).limit(1);
  const target = targetRows[0];
  if (!target) throw new ApiError(404, "target_not_found", "Target not found");
  const campaignSlug = input.campaign ?? "main";
  const campaignRows = await db.select().from(campaigns).where(eq(campaigns.slug, campaignSlug)).limit(1);
  const campaign = campaignRows[0];
  if (!campaign) throw new ApiError(404, "campaign_not_found", `Campaign "${campaignSlug}" not found`);
  const id = randomUUID();
  const now = new Date();
  await db.insert(rootCauseClusters).values({
    id,
    targetId: target.id,
    campaignId: campaign.id,
    title: input.title,
    weaknessCwe: input.weakness_cwe ?? null,
    owner: input.owner ?? null,
    createdByType: actor.type,
    createdById: actor.id ?? null,
    createdByLabel: actor.label,
    createdAt: now,
    updatedAt: now,
  });
  return getCluster(id);
}

export async function updateCluster(
  actor: Actor,
  id: string,
  input: { title?: string; weakness_cwe?: string | null; owner?: string | null },
) {
  const db = getDb();
  const rows = await db.select().from(rootCauseClusters).where(eq(rootCauseClusters.id, id)).limit(1);
  const existing = rows[0];
  if (!existing) throw new ApiError(404, "cluster_not_found", "Cluster not found");
  await db
    .update(rootCauseClusters)
    .set({
      title: input.title ?? existing.title,
      weaknessCwe: input.weakness_cwe === undefined ? existing.weaknessCwe : input.weakness_cwe,
      owner: input.owner === undefined ? existing.owner : input.owner,
      updatedAt: new Date(),
    })
    .where(eq(rootCauseClusters.id, id));
  return getCluster(id);
}

export async function deleteCluster(id: string) {
  const db = getDb();
  const result = await db.delete(rootCauseClusters).where(eq(rootCauseClusters.id, id)).returning({ id: rootCauseClusters.id });
  if (!result[0]) throw new ApiError(404, "cluster_not_found", "Cluster not found");
  return { deleted: true, id };
}

export async function addClusterVulnerabilities(actor: Actor, clusterId: string, vulnerabilityIds: string[]) {
  const db = getDb();
  const clusterRows = await db.select().from(rootCauseClusters).where(eq(rootCauseClusters.id, clusterId)).limit(1);
  const cluster = clusterRows[0];
  if (!cluster) throw new ApiError(404, "cluster_not_found", "Cluster not found");
  const unique = [...new Set(vulnerabilityIds)];
  const vulnRows = unique.length ? await db.select().from(vulnerabilities).where(inArray(vulnerabilities.id, unique)) : [];
  if (vulnRows.length !== unique.length) throw new ApiError(400, "vulnerability_not_found", "One or more vulnerabilities were not found");
  for (const vuln of vulnRows) {
    if (vuln.targetId !== cluster.targetId || vuln.campaignId !== cluster.campaignId) {
      throw new ApiError(409, "cross_scope_cluster", "Cluster members must share the cluster target and campaign");
    }
    if (vuln.mergedIntoId) {
      throw new ApiError(409, "merged_vulnerability", "Cannot add a merged vulnerability to a cluster");
    }
  }
  if (unique.length) {
    await db
      .insert(rootCauseClusterVulnerabilities)
      .values(unique.map((vulnerabilityId) => ({ clusterId, vulnerabilityId })))
      .onConflictDoNothing();
  }
  await db.update(rootCauseClusters).set({ updatedAt: new Date() }).where(eq(rootCauseClusters.id, clusterId));
  return getCluster(clusterId);
}

export async function removeClusterVulnerabilities(clusterId: string, vulnerabilityIds: string[]) {
  const db = getDb();
  if (vulnerabilityIds.length) {
    await db
      .delete(rootCauseClusterVulnerabilities)
      .where(
        and(
          eq(rootCauseClusterVulnerabilities.clusterId, clusterId),
          inArray(rootCauseClusterVulnerabilities.vulnerabilityId, vulnerabilityIds),
        ),
      );
  }
  return getCluster(clusterId);
}

export async function draftPlansForCluster(actor: Actor, clusterId: string) {
  const detail = await getCluster(clusterId);
  const created: string[] = [];
  const skipped: string[] = [];
  for (const vulnerability of detail.vulnerabilities) {
    const existing = await listPlans(vulnerability.id);
    if (existing.length) {
      skipped.push(vulnerability.id);
      continue;
    }
    const plan = await createPlan(actor, vulnerability.id, {});
    created.push(plan.id);
  }
  return { created, skipped, cluster_id: clusterId };
}

export async function suggestClusters(filters: ClusterListFilters = {}) {
  const db = getDb();
  const conditions = [
    isNull(vulnerabilities.mergedIntoId),
    ne(decisionPackets.lane, "accept"),
    inArray(decisionPackets.lifecycle, ["active", "verify"]),
  ];
  if (filters.target) conditions.push(eq(targets.slug, filters.target));
  if (filters.campaign) conditions.push(eq(campaigns.slug, filters.campaign));
  const rows = await db
    .select({
      id: vulnerabilities.id,
      title: vulnerabilities.title,
      primaryCwe: vulnerabilities.primaryCwe,
      subjectKey: vulnerabilities.subjectKey,
      target: targets.slug,
      campaign: campaigns.slug,
    })
    .from(vulnerabilities)
    .innerJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(and(...conditions));
  const groups = new Map<string, { key: string; target: string; campaign: string; items: Array<{ id: string; title: string }> }>();
  for (const row of rows) {
    const key = row.primaryCwe ?? `subject:${normalizeText(row.subjectKey ?? "unclassified")}`;
    const groupKey = `${row.target}\0${row.campaign}\0${key}`;
    const group = groups.get(groupKey) ?? { key, target: row.target, campaign: row.campaign, items: [] };
    group.items.push({ id: row.id, title: row.title });
    groups.set(groupKey, group);
  }
  return [...groups.values()]
    .filter((group) => group.items.length >= 2)
    .map((group) => ({
      title: group.key.startsWith("subject:")
        ? `Shared subject ${group.key.slice("subject:".length)}`
        : `${group.key} root cause cluster`,
      weakness_cwe: group.key.startsWith("subject:") ? null : group.key,
      target: group.target,
      campaign: group.campaign,
      vulnerability_ids: group.items.map((item) => item.id),
      vulnerabilities: group.items,
      reason: `${group.items.length} active vulnerabilities share ${group.key}`,
    }));
}
