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
  remediationPlans,
  runs,
  vulnerabilityContext,
  vulnerabilities,
  targetLabels,
  targets,
  type JsonRecord,
} from "@/db/schema";
import type { Actor } from "@/lib/auth/api";
import { ApiError } from "@/lib/http";
import { getPacket, recomputeVulnerabilityForFinding } from "@/lib/decisions/packets";
import { runCoversVulnerability } from "@/lib/coverage/service";
import { mergeVulnerabilities } from "@/lib/vulnerabilities/service";
import { recordFeedback } from "@/lib/feedback/service";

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
      unscored: sql<number>`count(*) filter (where ${findings.severity} = 'unscored')::int`,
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

  const vulnerabilityRows = await db
    .select()
    .from(vulnerabilities)
    .where(eq(vulnerabilities.id, row.finding.vulnerabilityId))
    .limit(1);
  const vulnerability = vulnerabilityRows[0] ?? null;
  const decision = vulnerability ? await getPacket(vulnerability.id) : null;
  const [contextRows, planRows] = vulnerability
    ? await Promise.all([
        db.select().from(vulnerabilityContext).where(eq(vulnerabilityContext.vulnerabilityId, vulnerability.id)).limit(1),
        db.select().from(remediationPlans).where(eq(remediationPlans.vulnerabilityId, vulnerability.id)).orderBy(asc(remediationPlans.createdAt)),
      ])
    : [[], []];
  const contextRow = contextRows[0] ?? null;

  return {
    ...row.finding,
    target: row.target,
    campaign: row.campaign,
    vulnerability: vulnerability
      ? {
          id: vulnerability.id,
          title: vulnerability.title,
          primaryCwe: vulnerability.primaryCwe,
          cwe: vulnerability.cwe,
          subjectKey: vulnerability.subjectKey,
        }
      : null,
    decision,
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
    })),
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
  input: {
    status?: FindingStatus;
    verificationStatus?: VerificationStatus;
    note?: string;
    riskAcceptedUntil?: string;
    riskAcceptedReason?: string;
  },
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

  const nextStatus = input.status ?? existing.status;
  if (input.status && input.status !== "risk_accepted") {
    updates.riskAcceptedUntil = null;
    updates.riskAcceptedReason = null;
    updates.riskAcceptedBy = null;
  }
  if (
    nextStatus === "risk_accepted" &&
    (input.status === "risk_accepted" || input.riskAcceptedUntil !== undefined || input.riskAcceptedReason !== undefined)
  ) {
    const untilRaw = input.riskAcceptedUntil ?? existing.riskAcceptedUntil?.toISOString();
    const reason = (input.riskAcceptedReason ?? existing.riskAcceptedReason ?? "").trim();
    if (!untilRaw || !reason) {
      throw new ApiError(
        400,
        "acceptance_details_required",
        "Risk acceptance requires risk_accepted_until and risk_accepted_reason",
      );
    }
    const untilDate = new Date(untilRaw);
    if (Number.isNaN(untilDate.getTime())) {
      throw new ApiError(400, "invalid_date", "risk_accepted_until must be a valid date");
    }
    updates.riskAcceptedUntil = untilDate;
    updates.riskAcceptedReason = reason;
    updates.riskAcceptedBy = actor.label;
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
  if (input.status && input.status !== existing.status) {
    const kind =
      input.status === "false_positive"
        ? "false_positive"
        : input.status === "risk_accepted"
          ? "risk_accepted"
          : input.status === "duplicate"
            ? "duplicate"
            : "triage_status";
    await recordFeedback({
      vulnerabilityId: existing.vulnerabilityId,
      findingId: id,
      kind,
      actor,
      payload: {
        from: existing.status,
        to: input.status,
        tool: existing.tool,
        rule_key: existing.ruleId ?? existing.category ?? "unknown",
        risk_accepted_until: updates.riskAcceptedUntil ? new Date(updates.riskAcceptedUntil).toISOString() : null,
        risk_accepted_reason: updates.riskAcceptedReason ?? null,
      },
    });
  }
  await recomputeVulnerabilityForFinding(id);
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
    runId?: string;
    force?: boolean;
    reason?: string;
  },
) {
  const db = getDb();
  const existingRows = await db.select().from(findings).where(eq(findings.id, id)).limit(1);
  const existing = existingRows[0];
  if (!existing) throw new ApiError(404, "finding_not_found", "Finding not found");

  const forced = Boolean(input.force);
  const reason = input.reason?.trim() ? input.reason.trim() : null;
  if (forced && !reason) {
    throw new ApiError(400, "reason_required", "force requires a non-empty reason");
  }
  let runId = input.runId ?? null;
  let coverageOk: boolean | null = null;

  if (runId) {
    const runRows = await db
      .select({ id: runs.id, targetId: runs.targetId, campaignId: runs.campaignId })
      .from(runs)
      .where(eq(runs.id, runId))
      .limit(1);
    const run = runRows[0];
    if (!run) throw new ApiError(400, "invalid_run", "run_id does not exist");
    if (run.targetId !== existing.targetId || run.campaignId !== existing.campaignId) {
      throw new ApiError(400, "invalid_run", "run_id must belong to the finding's target and campaign");
    }
  }

  if (input.result === "verified") {
    const rerunMethod = input.method === "rerun" || input.method === "artex_retest";
    if (rerunMethod) {
      if (!runId) {
        if (!forced) {
          throw new ApiError(
            409,
            "coverage_insufficient",
            `Verification with method "${input.method}" requires run_id whose coverage includes the finding subject; pass force with a reason to override`,
            { reason: "coverage_unknown" },
          );
        }
        coverageOk = false;
      } else {
        const coverage = await runCoversVulnerability(runId, existing.vulnerabilityId);
        if (coverage.covered) {
          coverageOk = true;
        } else if (!forced) {
          throw new ApiError(
            409,
            "coverage_insufficient",
            `Run ${runId} does not establish coverage of the finding subject (${coverage.reason ?? "coverage_incomplete"})`,
            { reason: coverage.reason, missing: coverage.missing, source: coverage.source },
          );
        } else {
          coverageOk = false;
        }
      }
    } else {
      if (!input.note?.trim() && !reason) {
        throw new ApiError(400, "note_required", "Manual verification requires a note or reason explaining the evidence");
      }
      coverageOk = false;
    }
  }

  const nextVerification: VerificationStatus =
    input.result === "verified" ? "verified" : input.result === "failed" ? "failed" : "blocked";
  const nextStatus: FindingStatus =
    input.result === "verified" ? "fixed" : input.result === "failed" ? "confirmed" : existing.status;

  const now = new Date();
  await db.insert(findingVerifications).values({
    id: crypto.randomUUID(),
    findingId: id,
    runId,
    result: input.result,
    method: input.method,
    note: input.note ?? null,
    evidence: input.evidence ?? null,
    coverageOk,
    force: forced,
    reason,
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
      metadata: {
        result: input.result,
        method: input.method,
        run_id: runId,
        coverage_ok: coverageOk,
        force: forced,
      },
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
  const feedbackKind =
    input.result === "verified"
      ? "verification_verified"
      : input.result === "failed"
        ? "verification_failed"
        : "verification_blocked";
  await recordFeedback({
    vulnerabilityId: existing.vulnerabilityId,
    findingId: id,
    kind: feedbackKind,
    actor,
    payload: {
      result: input.result,
      method: input.method,
      run_id: runId,
      coverage_ok: coverageOk,
      force: forced,
      reason,
      tool: existing.tool,
      rule_key: existing.ruleId ?? existing.category ?? "unknown",
    },
  });
  await recomputeVulnerabilityForFinding(id);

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

  if (decision === "accept") {
    const pair = await db
      .select({ id: findings.id, vulnerabilityId: findings.vulnerabilityId })
      .from(findings)
      .where(inArray(findings.id, [link.findingAId, link.findingBId]));
    const a = pair.find((row) => row.id === link.findingAId);
    const b = pair.find((row) => row.id === link.findingBId);
    if (a && b && a.vulnerabilityId !== b.vulnerabilityId) {
      try {
        await mergeVulnerabilities(actor, a.vulnerabilityId, b.vulnerabilityId, `Accepted duplicate link ${linkId}`);
      } catch (error) {
        await db
          .update(findingLinks)
          .set({ state: "suggested", decidedAt: null, decidedBy: null })
          .where(eq(findingLinks.id, linkId));
        throw error;
      }
    }
  }

  if (decision === "dismiss") {
    const rows = await db
      .select({ tool: findings.tool, ruleId: findings.ruleId, category: findings.category, vulnerabilityId: findings.vulnerabilityId })
      .from(findings)
      .where(eq(findings.id, findingId))
      .limit(1);
    const finding = rows[0];
    if (finding) {
      await recordFeedback({
        vulnerabilityId: finding.vulnerabilityId,
        findingId,
        kind: "link_dismissed",
        actor,
        payload: {
          link_id: linkId,
          tool: finding.tool,
          rule_key: finding.ruleId ?? finding.category ?? "unknown",
        },
      });
    }
  }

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
