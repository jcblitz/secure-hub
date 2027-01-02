import { and, asc, count, countDistinct, desc, eq, inArray, sql } from "drizzle-orm";
import type { TargetCriticality, TargetEnvironment, TargetKind } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import {
  appSettings,
  campaigns,
  findingOccurrences,
  findings,
  labels,
  runArtifacts,
  runCoverage,
  runs,
  targetLabels,
  targets,
} from "@/db/schema";
import { getEnv } from "@/lib/env";
import { ApiError } from "@/lib/http";

export async function listTargets(campaign?: string) {
  const db = getDb();
  const [targetRows, labelRows, counts] = await Promise.all([
    db.select().from(targets).orderBy(asc(targets.name)),
    db
      .select({ targetId: targetLabels.targetId, name: labels.name, color: labels.color })
      .from(targetLabels)
      .innerJoin(labels, eq(targetLabels.labelId, labels.id))
      .orderBy(asc(labels.name)),
    db
      .select({
        targetId: findings.targetId,
        total: count(),
        open: sql<number>`count(*) filter (where ${findings.status} in ('open','confirmed','in_progress'))::int`,
        critical: sql<number>`count(*) filter (where ${findings.severity} = 'critical')::int`,
        high: sql<number>`count(*) filter (where ${findings.severity} = 'high')::int`,
        notDetected: sql<number>`count(*) filter (where ${findings.detectionState} = 'not_detected')::int`,
      })
      .from(findings)
      .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
      .where(campaign ? eq(campaigns.slug, campaign) : undefined)
      .groupBy(findings.targetId),
  ]);

  const labelsByTarget = new Map<string, Array<{ name: string; color: string | null }>>();
  for (const label of labelRows) {
    const list = labelsByTarget.get(label.targetId) ?? [];
    list.push({ name: label.name, color: label.color });
    labelsByTarget.set(label.targetId, list);
  }
  const countsByTarget = new Map(counts.map((row) => [row.targetId, row]));

  return targetRows.map((target) => ({
    ...target,
    labels: labelsByTarget.get(target.id) ?? [],
    stats: countsByTarget.get(target.id) ?? {
      total: 0,
      open: 0,
      critical: 0,
      high: 0,
      notDetected: 0,
    },
  }));
}

export async function getTarget(slug: string) {
  const db = getDb();
  const rows = await db.select().from(targets).where(eq(targets.slug, slug)).limit(1);
  const target = rows[0];
  if (!target) throw new ApiError(404, "target_not_found", "Target not found");

  const [labelRows, campaignRows, runRows, severityRows] = await Promise.all([
    db
      .select({ id: labels.id, name: labels.name, color: labels.color })
      .from(targetLabels)
      .innerJoin(labels, eq(targetLabels.labelId, labels.id))
      .where(eq(targetLabels.targetId, target.id))
      .orderBy(asc(labels.name)),
    db
      .select({
        campaignId: campaigns.id,
        slug: campaigns.slug,
        name: campaigns.name,
        total: count(),
        open: sql<number>`count(*) filter (where ${findings.status} in ('open','confirmed','in_progress'))::int`,
        critical: sql<number>`count(*) filter (where ${findings.severity} = 'critical')::int`,
      })
      .from(findings)
      .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
      .where(eq(findings.targetId, target.id))
      .groupBy(campaigns.id, campaigns.slug, campaigns.name)
      .orderBy(asc(campaigns.slug)),
    db
      .select({
        id: runs.id,
        tool: runs.tool,
        status: runs.status,
        sourceRef: runs.sourceRef,
        createdAt: runs.createdAt,
        externalId: runs.externalId,
        campaignSlug: campaigns.slug,
        summary: runs.summary,
      })
      .from(runs)
      .innerJoin(campaigns, eq(runs.campaignId, campaigns.id))
      .where(eq(runs.targetId, target.id))
      .orderBy(desc(runs.createdAt))
      .limit(10),
    db
      .select({
        total: sql<number>`count(*)::int`,
        critical: sql<number>`count(*) filter (where ${findings.severity} = 'critical')::int`,
        high: sql<number>`count(*) filter (where ${findings.severity} = 'high')::int`,
        medium: sql<number>`count(*) filter (where ${findings.severity} = 'medium')::int`,
        low: sql<number>`count(*) filter (where ${findings.severity} = 'low')::int`,
        open: sql<number>`count(*) filter (where ${findings.status} = 'open')::int`,
        confirmed: sql<number>`count(*) filter (where ${findings.status} = 'confirmed')::int`,
        inProgress: sql<number>`count(*) filter (where ${findings.status} = 'in_progress')::int`,
        fixed: sql<number>`count(*) filter (where ${findings.status} = 'fixed')::int`,
        notDetected: sql<number>`count(*) filter (where ${findings.detectionState} = 'not_detected')::int`,
      })
      .from(findings)
      .where(eq(findings.targetId, target.id)),
  ]);

  return {
    ...target,
    labels: labelRows,
    campaigns: campaignRows,
    runs: runRows,
    stats: severityRows[0] ?? null,
  };
}

export async function createTarget(input: {
  slug: string;
  name: string;
  kind: TargetKind;
  externalRef?: string;
  description?: string;
  labels?: string[];
  criticality?: TargetCriticality;
  owner?: string;
  environment?: TargetEnvironment;
}) {
  const db = getDb();
  const existing = await db.select({ id: targets.id }).from(targets).where(eq(targets.slug, input.slug)).limit(1);
  if (existing[0]) throw new ApiError(409, "target_exists", `Target "${input.slug}" already exists`);
  const inserted = await db
    .insert(targets)
    .values({
      id: crypto.randomUUID(),
      slug: input.slug,
      name: input.name,
      kind: input.kind,
      externalRef: input.externalRef ?? null,
      description: input.description ?? null,
      criticality: input.criticality ?? "unknown",
      owner: input.owner ?? null,
      environment: input.environment ?? "unknown",
    })
    .returning();
  if (input.labels?.length) await setTargetLabels(inserted[0]!.id, input.labels);
  return getTarget(input.slug);
}

export async function updateTarget(
  slug: string,
  input: {
    name?: string;
    kind?: TargetKind;
    externalRef?: string | null;
    description?: string | null;
    criticality?: TargetCriticality;
    owner?: string | null;
    environment?: TargetEnvironment;
  },
) {
  const db = getDb();
  const rows = await db.select().from(targets).where(eq(targets.slug, slug)).limit(1);
  const target = rows[0];
  if (!target) throw new ApiError(404, "target_not_found", "Target not found");
  await db
    .update(targets)
    .set({
      name: input.name ?? target.name,
      kind: input.kind ?? target.kind,
      externalRef: input.externalRef === undefined ? target.externalRef : input.externalRef,
      description: input.description === undefined ? target.description : input.description,
      criticality: input.criticality ?? target.criticality,
      owner: input.owner === undefined ? target.owner : input.owner,
      environment: input.environment ?? target.environment,
      updatedAt: new Date(),
    })
    .where(eq(targets.id, target.id));
  if (
    input.criticality !== undefined ||
    input.owner !== undefined ||
    input.environment !== undefined
  ) {
    const { recomputeVulnerabilitiesForTarget } = await import("@/lib/decisions/packets");
    await recomputeVulnerabilitiesForTarget(target.id);
  }
  return getTarget(slug);
}

export async function setTargetLabels(targetId: string, add: string[], remove: string[] = []) {
  const db = getDb();
  for (const name of add) {
    const inserted = await db
      .insert(labels)
      .values({ id: crypto.randomUUID(), name })
      .onConflictDoNothing({ target: labels.name })
      .returning({ id: labels.id });
    const labelId =
      inserted[0]?.id ??
      (await db.select({ id: labels.id }).from(labels).where(eq(labels.name, name)).limit(1))[0]?.id;
    if (labelId) {
      await db.insert(targetLabels).values({ targetId, labelId }).onConflictDoNothing();
    }
  }
  if (remove.length) {
    const ids = await db.select({ id: labels.id }).from(labels).where(inArray(labels.name, remove));
    for (const label of ids) {
      await db
        .delete(targetLabels)
        .where(and(eq(targetLabels.targetId, targetId), eq(targetLabels.labelId, label.id)));
    }
  }
  return true;
}

export async function listCampaigns() {
  const db = getDb();
  const [rows, counts] = await Promise.all([
    db.select().from(campaigns).orderBy(asc(campaigns.slug)),
    db
      .select({
        campaignId: findings.campaignId,
        total: count(),
        open: sql<number>`count(*) filter (where ${findings.status} in ('open','confirmed','in_progress'))::int`,
        critical: sql<number>`count(*) filter (where ${findings.severity} = 'critical')::int`,
        targets: countDistinct(findings.targetId),
      })
      .from(findings)
      .groupBy(findings.campaignId),
  ]);
  const byCampaign = new Map(counts.map((row) => [row.campaignId, row]));
  return rows.map((campaign) => ({
    ...campaign,
    stats: byCampaign.get(campaign.id) ?? { total: 0, open: 0, critical: 0, targets: 0 },
  }));
}

export async function createCampaign(input: { slug: string; name: string; description?: string }) {
  const db = getDb();
  const existing = await db.select({ id: campaigns.id }).from(campaigns).where(eq(campaigns.slug, input.slug)).limit(1);
  if (existing[0]) throw new ApiError(409, "campaign_exists", `Campaign "${input.slug}" already exists`);
  await db.insert(campaigns).values({
    id: crypto.randomUUID(),
    slug: input.slug,
    name: input.name,
    description: input.description ?? null,
    isDefault: false,
  });
  return listCampaigns();
}

export async function updateCampaign(
  slug: string,
  input: { name?: string; description?: string | null },
) {
  const db = getDb();
  const rows = await db.select().from(campaigns).where(eq(campaigns.slug, slug)).limit(1);
  const campaign = rows[0];
  if (!campaign) throw new ApiError(404, "campaign_not_found", "Campaign not found");
  await db
    .update(campaigns)
    .set({
      name: input.name ?? campaign.name,
      description: input.description === undefined ? campaign.description : input.description,
    })
    .where(eq(campaigns.id, campaign.id));
  return listCampaigns();
}

export async function listLabels(campaign?: string) {
  const db = getDb();
  const [rows, targetCounts, findingCounts] = await Promise.all([
    db.select().from(labels).orderBy(asc(labels.name)),
    db
      .select({ labelId: targetLabels.labelId, targets: count() })
      .from(targetLabels)
      .groupBy(targetLabels.labelId),
    db
      .select({ labelId: targetLabels.labelId, findingsCount: count(findings.id) })
      .from(targetLabels)
      .innerJoin(findings, eq(findings.targetId, targetLabels.targetId))
      .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
      .where(campaign ? eq(campaigns.slug, campaign) : undefined)
      .groupBy(targetLabels.labelId),
  ]);
  const targetsByLabel = new Map(targetCounts.map((row) => [row.labelId, Number(row.targets)]));
  const findingsByLabel = new Map(findingCounts.map((row) => [row.labelId, Number(row.findingsCount)]));
  return rows.map((label) => ({
    ...label,
    targetCount: targetsByLabel.get(label.id) ?? 0,
    findingCount: findingsByLabel.get(label.id) ?? 0,
  }));
}

export async function createLabel(name: string, color?: string) {
  const db = getDb();
  const existing = await db.select({ id: labels.id }).from(labels).where(eq(labels.name, name)).limit(1);
  if (existing[0]) throw new ApiError(409, "label_exists", `Label "${name}" already exists`);
  await db.insert(labels).values({ id: crypto.randomUUID(), name, color: color ?? null });
  return listLabels();
}

export async function updateLabel(name: string, input: { name?: string; color?: string | null }) {
  const db = getDb();
  const rows = await db.select().from(labels).where(eq(labels.name, name)).limit(1);
  const label = rows[0];
  if (!label) throw new ApiError(404, "label_not_found", "Label not found");
  await db
    .update(labels)
    .set({
      name: input.name ?? label.name,
      color: input.color === undefined ? label.color : input.color,
    })
    .where(eq(labels.id, label.id));
  return listLabels();
}

export async function deleteLabel(name: string) {
  const db = getDb();
  const rows = await db.select({ id: labels.id }).from(labels).where(eq(labels.name, name)).limit(1);
  if (!rows[0]) throw new ApiError(404, "label_not_found", "Label not found");
  await db.delete(labels).where(eq(labels.id, rows[0].id));
  return true;
}

export async function listRuns(filters: {
  target?: string;
  campaign?: string;
  tool?: string;
  page?: number;
  pageSize?: number;
}) {
  const db = getDb();
  const conditions = [];
  if (filters.target) conditions.push(eq(targets.slug, filters.target));
  if (filters.campaign) conditions.push(eq(campaigns.slug, filters.campaign));
  if (filters.tool) conditions.push(eq(runs.tool, filters.tool));
  const page = Math.max(1, filters.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, filters.pageSize ?? 50));

  const rows = await db
    .select({
      id: runs.id,
      tool: runs.tool,
      toolVersion: runs.toolVersion,
      externalId: runs.externalId,
      status: runs.status,
      sourceRef: runs.sourceRef,
      createdAt: runs.createdAt,
      completedAt: runs.completedAt,
      summary: runs.summary,
      target: { id: targets.id, slug: targets.slug, name: targets.name },
      campaign: { id: campaigns.id, slug: campaigns.slug, name: campaigns.name },
    })
    .from(runs)
    .innerJoin(targets, eq(runs.targetId, targets.id))
    .innerJoin(campaigns, eq(runs.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined)
    .orderBy(desc(runs.createdAt))
    .limit(pageSize)
    .offset((page - 1) * pageSize);

  const totalRows = await db
    .select({ value: count() })
    .from(runs)
    .innerJoin(targets, eq(runs.targetId, targets.id))
    .innerJoin(campaigns, eq(runs.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined);

  return { items: rows, total: Number(totalRows[0]?.value ?? 0), page, pageSize };
}

export async function getRun(id: string) {
  const db = getDb();
  const rows = await db
    .select({
      run: runs,
      target: targets,
      campaign: campaigns,
    })
    .from(runs)
    .innerJoin(targets, eq(runs.targetId, targets.id))
    .innerJoin(campaigns, eq(runs.campaignId, campaigns.id))
    .where(eq(runs.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) throw new ApiError(404, "run_not_found", "Run not found");

  const occurrences = await db
    .select({
      id: findingOccurrences.id,
      detected: findingOccurrences.detected,
      sourceId: findingOccurrences.sourceId,
      finding: {
        id: findings.id,
        title: findings.title,
        severity: findings.severity,
        status: findings.status,
        detectionState: findings.detectionState,
      },
    })
    .from(findingOccurrences)
    .innerJoin(findings, eq(findingOccurrences.findingId, findings.id))
    .where(eq(findingOccurrences.runId, id))
    .orderBy(desc(findings.severity))
    .limit(2000);

  const artifacts = await db
    .select({
      id: runArtifacts.id,
      filename: runArtifacts.filename,
      contentType: runArtifacts.contentType,
      size: runArtifacts.size,
      kind: runArtifacts.kind,
      createdAt: runArtifacts.createdAt,
    })
    .from(runArtifacts)
    .where(eq(runArtifacts.runId, id))
    .orderBy(asc(runArtifacts.createdAt));

  const coverage = await db
    .select()
    .from(runCoverage)
    .where(eq(runCoverage.runId, id));

  return {
    ...row.run,
    target: row.target,
    campaign: row.campaign,
    findings: occurrences,
    artifacts,
    coverage: coverage.map((entry) => ({
      kind: entry.subjectKind,
      key: entry.subjectKey,
      match: entry.matchMode,
      source: entry.source,
      label: entry.label,
    })),
  };
}

export async function getSetting(key: string): Promise<unknown | null> {
  const db = getDb();
  const rows = await db.select().from(appSettings).where(eq(appSettings.key, key)).limit(1);
  return rows[0]?.value ?? null;
}

export async function setSetting(key: string, value: unknown) {
  const db = getDb();
  await db
    .insert(appSettings)
    .values({ key, value })
    .onConflictDoUpdate({ target: appSettings.key, set: { value, updatedAt: new Date() } });
}

export async function getRuntimeSettings() {
  const [artexBaseUrl] = await Promise.all([getSetting("artex_base_url")]);
  return {
    publicBaseUrl: getEnv().PUBLIC_BASE_URL,
    artexBaseUrl:
      typeof artexBaseUrl === "string" && artexBaseUrl
        ? artexBaseUrl
        : getEnv().ARTEX_BASE_URL || "",
  };
}

export async function getCampaignOptions() {
  const db = getDb();
  return db
    .select({ id: campaigns.id, slug: campaigns.slug, name: campaigns.name, isDefault: campaigns.isDefault })
    .from(campaigns)
    .orderBy(desc(campaigns.isDefault), asc(campaigns.slug));
}
