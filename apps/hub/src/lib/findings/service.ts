import { and, asc, count, desc, eq, inArray, or, sql } from "drizzle-orm";
import type {
  FindingStatus,
  Severity,
  VerificationMethod,
  VerificationStatus,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import {
  campaigns,
  findingEvents,
  findingLinks,
  findingOccurrences,
  findingVerifications,
  findings,
  labels,
  runs,
  targetLabels,
  targets,
  type JsonRecord,
} from "@/db/schema";
import type { Actor } from "@/lib/auth/api";
import { ApiError } from "@/lib/http";

export interface FindingFilters {
  target?: string;
  labels?: string[];
  campaign?: string;
  statuses?: FindingStatus[];
  verifications?: VerificationStatus[];
  severities?: Severity[];
  tool?: string;
  q?: string;
  detection?: "detected" | "not_detected";
  hasLinks?: boolean;
  sort?: "severity" | "last_seen" | "first_seen" | "title";
  page?: number;
  pageSize?: number;
}

const SEVERITY_ORDER = sql`CASE ${findings.severity}
  WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC`;

function filtersToConditions(filters: FindingFilters) {
  const conditions = [];
  if (filters.target) conditions.push(eq(targets.slug, filters.target));
  if (filters.campaign) conditions.push(eq(campaigns.slug, filters.campaign));
  if (filters.statuses?.length) conditions.push(inArray(findings.status, filters.statuses));
  if (filters.verifications?.length) {
    conditions.push(inArray(findings.verificationStatus, filters.verifications));
  }
  if (filters.severities?.length) conditions.push(inArray(findings.severity, filters.severities));
  if (filters.tool) conditions.push(eq(findings.tool, filters.tool));
  if (filters.detection) conditions.push(eq(findings.detectionState, filters.detection));
  if (filters.q) {
    const needle = `%${filters.q}%`;
    conditions.push(
      or(
        sql`${findings.title} ILIKE ${needle}`,
        sql`${findings.description} ILIKE ${needle}`,
        sql`${findings.category} ILIKE ${needle}`,
        sql`${targets.slug} ILIKE ${needle}`,
      ),
    );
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
        WHERE tl.target_id = ${findings.targetId} AND l.name IN (${labelList})
      )`,
    );
  }
  if (filters.hasLinks) {
    conditions.push(
      sql`EXISTS (
        SELECT 1 FROM finding_links fl
        WHERE (fl.finding_a_id = ${findings.id} OR fl.finding_b_id = ${findings.id})
          AND fl.state <> 'dismissed'
      )`,
    );
  }
  return conditions;
}

function orderBy(sort: FindingFilters["sort"]) {
  switch (sort) {
    case "last_seen":
      return [desc(findings.lastSeenAt), desc(findings.updatedAt)];
    case "first_seen":
      return [asc(findings.createdAt)];
    case "title":
      return [asc(findings.title)];
    case "severity":
    default:
      return [SEVERITY_ORDER, desc(findings.lastSeenAt), asc(findings.title)];
  }
}

export async function listFindings(filters: FindingFilters) {
  const db = getDb();
  const conditions = filtersToConditions(filters);
  const page = Math.max(1, filters.page ?? 1);
  const pageSize = Math.min(200, Math.max(1, filters.pageSize ?? 50));

  const rows = await db
    .select({
      id: findings.id,
      title: findings.title,
      description: findings.description,
      severity: findings.severity,
      category: findings.category,
      cwe: findings.cwe,
      status: findings.status,
      verificationStatus: findings.verificationStatus,
      detectionState: findings.detectionState,
      tool: findings.tool,
      sourceVerdict: findings.sourceVerdict,
      sourceFingerprint: findings.sourceFingerprint,
      confidence: findings.confidence,
      lastSeenAt: findings.lastSeenAt,
      createdAt: findings.createdAt,
      assets: findings.assets,
      location: findings.location,
      target: {
        id: targets.id,
        slug: targets.slug,
        name: targets.name,
        kind: targets.kind,
      },
      campaign: {
        id: campaigns.id,
        slug: campaigns.slug,
        name: campaigns.name,
      },
    })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined)
    .orderBy(...orderBy(filters.sort))
    .limit(pageSize)
    .offset((page - 1) * pageSize);

  const totalRows = await db
    .select({ value: count() })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined);

  const total = Number(totalRows[0]?.value ?? 0);

  const linkedIds = rows.length
    ? await db
        .select({ id: findingLinks.findingAId, other: findingLinks.findingBId, state: findingLinks.state })
        .from(findingLinks)
        .where(
          and(
            or(
              inArray(findingLinks.findingAId, rows.map((row) => row.id)),
              inArray(findingLinks.findingBId, rows.map((row) => row.id)),
            ),
            sql`${findingLinks.state} <> 'dismissed'`,
          ),
        )
    : [];
  const linkCounts = new Map<string, number>();
  for (const link of linkedIds) {
    linkCounts.set(link.id, (linkCounts.get(link.id) ?? 0) + 1);
    linkCounts.set(link.other, (linkCounts.get(link.other) ?? 0) + 1);
  }

  return {
    items: rows.map((row) => ({ ...row, linkCount: linkCounts.get(row.id) ?? 0 })),
    total,
    page,
    pageSize,
  };
}

export async function getFindingStats(filters: FindingFilters) {
  const db = getDb();
  const conditions = filtersToConditions(filters);
  const rows = await db
    .select({
      total: sql<number>`count(*)::int`,
      critical: sql<number>`count(*) filter (where ${findings.severity} = 'critical')::int`,
      high: sql<number>`count(*) filter (where ${findings.severity} = 'high')::int`,
      medium: sql<number>`count(*) filter (where ${findings.severity} = 'medium')::int`,
      low: sql<number>`count(*) filter (where ${findings.severity} = 'low')::int`,
      info: sql<number>`count(*) filter (where ${findings.severity} = 'info')::int`,
      open: sql<number>`count(*) filter (where ${findings.status} = 'open')::int`,
      confirmed: sql<number>`count(*) filter (where ${findings.status} = 'confirmed')::int`,
      inProgress: sql<number>`count(*) filter (where ${findings.status} = 'in_progress')::int`,
      fixed: sql<number>`count(*) filter (where ${findings.status} = 'fixed')::int`,
      resolved: sql<number>`count(*) filter (where ${findings.status} = 'resolved')::int`,
      notDetected: sql<number>`count(*) filter (where ${findings.detectionState} = 'not_detected')::int`,
      verified: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'verified')::int`,
    })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(conditions.length ? and(...conditions) : undefined);
  return rows[0] ?? null;
}

export async function getFinding(id: string) {
  const db = getDb();
  const rows = await db
    .select({
      finding: findings,
      target: targets,
      campaign: campaigns,
    })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(eq(findings.id, id))
    .limit(1);
  const row = rows[0];
  if (!row) throw new ApiError(404, "finding_not_found", "Finding not found");

  const [events, verifications, occurrences, links] = await Promise.all([
    db
      .select()
      .from(findingEvents)
      .where(eq(findingEvents.findingId, id))
      .orderBy(desc(findingEvents.createdAt))
      .limit(200),
    db
      .select()
      .from(findingVerifications)
      .where(eq(findingVerifications.findingId, id))
      .orderBy(desc(findingVerifications.createdAt))
      .limit(100),
    db
      .select({
        occurrence: findingOccurrences,
        run: {
          id: runs.id,
          externalId: runs.externalId,
          tool: runs.tool,
          status: runs.status,
          sourceRef: runs.sourceRef,
          createdAt: runs.createdAt,
        },
      })
      .from(findingOccurrences)
      .innerJoin(runs, eq(findingOccurrences.runId, runs.id))
      .where(eq(findingOccurrences.findingId, id))
      .orderBy(desc(runs.createdAt))
      .limit(50),
    db
      .select()
      .from(findingLinks)
      .where(or(eq(findingLinks.findingAId, id), eq(findingLinks.findingBId, id)))
      .orderBy(desc(findingLinks.createdAt)),
  ]);

  const otherIds = links
    .filter((link) => link.state !== "dismissed")
    .map((link) => (link.findingAId === id ? link.findingBId : link.findingAId));
  const others = otherIds.length
    ? await db
        .select({
          id: findings.id,
          title: findings.title,
          severity: findings.severity,
          status: findings.status,
          verificationStatus: findings.verificationStatus,
          tool: findings.tool,
          targetId: findings.targetId,
        })
        .from(findings)
        .where(inArray(findings.id, otherIds))
    : [];
  const otherMap = new Map(others.map((other) => [other.id, other]));

  return {
    ...row.finding,
    target: row.target,
    campaign: row.campaign,
    events,
    verifications: verifications.map((verification) => ({
      ...verification,
      run: null,
    })),
    occurrences: occurrences.map((entry) => ({
      ...entry.occurrence,
      run: entry.run,
    })),
    links: links.map((link) => ({
      ...link,
      other: otherMap.get(link.findingAId === id ? link.findingBId : link.findingAId) ?? null,
    })),
  };
}

export type FindingDetail = Awaited<ReturnType<typeof getFinding>>;

async function insertEvent(
  findingId: string,
  actor: Actor,
  input: {
    kind: string;
    fromStatus?: string | null;
    toStatus?: string | null;
    fromVerification?: string | null;
    toVerification?: string | null;
    note?: string | null;
    metadata?: JsonRecord;
  },
) {
  const db = getDb();
  await db.insert(findingEvents).values({
    id: crypto.randomUUID(),
    findingId,
    kind: input.kind,
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
    fromStatus: input.fromStatus ?? null,
    toStatus: input.toStatus ?? null,
    fromVerification: input.fromVerification ?? null,
    toVerification: input.toVerification ?? null,
    note: input.note ?? null,
    metadata: input.metadata,
  });
}

export async function updateFinding(
  id: string,
  actor: Actor,
  input: { status?: FindingStatus; verificationStatus?: VerificationStatus; note?: string },
) {
  const db = getDb();
  const existingRows = await db.select().from(findings).where(eq(findings.id, id)).limit(1);
  const existing = existingRows[0];
  if (!existing) throw new ApiError(404, "finding_not_found", "Finding not found");

  const now = new Date();
  const updates: Partial<typeof findings.$inferInsert> = { updatedAt: now };

  if (input.status && input.status !== existing.status) {
    updates.status = input.status;
    updates.statusSource = "hub";
    await insertEvent(id, actor, {
      kind: "status_changed",
      fromStatus: existing.status,
      toStatus: input.status,
      note: input.note,
    });
  }
  if (input.verificationStatus && input.verificationStatus !== existing.verificationStatus) {
    updates.verificationStatus = input.verificationStatus;
    updates.verificationSource = "hub";
    await insertEvent(id, actor, {
      kind: "verification_changed",
      fromVerification: existing.verificationStatus,
      toVerification: input.verificationStatus,
      note: input.note,
    });
  }
  if (input.note) {
    await insertEvent(id, actor, { kind: "note", note: input.note });
  }

  await db.update(findings).set(updates).where(eq(findings.id, id));
  return getFinding(id);
}

export async function recordVerification(
  id: string,
  actor: Actor,
  input: {
    result: "verified" | "failed" | "blocked";
    method: VerificationMethod;
    note?: string;
    evidence?: JsonRecord;
  },
) {
  const db = getDb();
  const existingRows = await db.select().from(findings).where(eq(findings.id, id)).limit(1);
  const existing = existingRows[0];
  if (!existing) throw new ApiError(404, "finding_not_found", "Finding not found");

  const nextVerification: VerificationStatus =
    input.result === "verified" ? "verified" : input.result === "failed" ? "failed" : "blocked";
  const nextStatus: FindingStatus =
    input.result === "verified" ? "fixed" : input.result === "failed" ? "confirmed" : existing.status;

  const now = new Date();
  await db.insert(findingVerifications).values({
    id: crypto.randomUUID(),
    findingId: id,
    result: input.result,
    method: input.method,
    note: input.note ?? null,
    evidence: input.evidence ?? null,
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
  });

  await db
    .update(findings)
    .set({
      verificationStatus: nextVerification,
      verificationSource: "hub",
      status: nextStatus,
      statusSource: nextStatus !== existing.status ? "hub" : existing.statusSource,
      updatedAt: now,
    })
    .where(eq(findings.id, id));

  if (nextVerification !== existing.verificationStatus) {
    await insertEvent(id, actor, {
      kind: "verification_changed",
      fromVerification: existing.verificationStatus,
      toVerification: nextVerification,
      note: input.note,
      metadata: { result: input.result, method: input.method },
    });
  }
  if (nextStatus !== existing.status) {
    await insertEvent(id, actor, {
      kind: "status_changed",
      fromStatus: existing.status,
      toStatus: nextStatus,
      note: input.note,
      metadata: { source: "verification", result: input.result },
    });
  }

  return getFinding(id);
}

export async function addNote(id: string, actor: Actor, note: string) {
  const db = getDb();
  const existing = await db.select({ id: findings.id }).from(findings).where(eq(findings.id, id)).limit(1);
  if (!existing[0]) throw new ApiError(404, "finding_not_found", "Finding not found");
  await insertEvent(id, actor, { kind: "note", note });
  return getFinding(id);
}

export async function decideLink(
  findingId: string,
  linkId: string,
  actor: Actor,
  decision: "accept" | "dismiss",
) {
  const db = getDb();
  const rows = await db.select().from(findingLinks).where(eq(findingLinks.id, linkId)).limit(1);
  const link = rows[0];
  if (!link || (link.findingAId !== findingId && link.findingBId !== findingId)) {
    throw new ApiError(404, "link_not_found", "Link not found for this finding");
  }
  await db
    .update(findingLinks)
    .set({
      state: decision === "accept" ? "accepted" : "dismissed",
      decidedAt: new Date(),
      decidedBy: actor.label,
    })
    .where(eq(findingLinks.id, linkId));
  await insertEvent(findingId, actor, {
    kind: "link",
    note: decision === "accept" ? "Accepted a probable duplicate link" : "Dismissed a probable duplicate link",
    metadata: { link_id: linkId, decision },
  });
  return getFinding(findingId);
}

export async function getTargetsForFilter() {
  const db = getDb();
  return db
    .select({ id: targets.id, slug: targets.slug, name: targets.name, kind: targets.kind })
    .from(targets)
    .orderBy(asc(targets.name));
}

export async function getLabelsForFilter() {
  const db = getDb();
  return db.select({ id: labels.id, name: labels.name, color: labels.color }).from(labels).orderBy(asc(labels.name));
}

export async function getToolsForFilter() {
  const db = getDb();
  const rows = await db
    .selectDistinct({ tool: findings.tool })
    .from(findings)
    .orderBy(asc(findings.tool));
  return rows.map((row) => row.tool);
}
