import { and, count, eq, gte, lte, sql } from "drizzle-orm";
import { getDb } from "@/db/client";
import {
  campaigns,
  decisionPackets,
  feedbackEvents,
  findingEvents,
  findingLinks,
  findingVerifications,
  findings,
  remediationPlans,
  targets,
  vulnerabilityContext,
  vulnerabilities,
} from "@/db/schema";

export interface BaselineMetrics {
  metrics_version: number;
  generated_at: string;
  findings_total: number;
  detected_findings: number;
  vulnerabilities_total: number;
  raw_to_unique_ratio: number | null;
  by_severity: Record<string, number>;
  by_status: Record<string, number>;
  by_verification: Record<string, number>;
  not_detected: number;
  link_suggestions: { suggested: number; accepted: number; dismissed: number };
  reopened_events: number;
}

export async function getBaselineMetrics(): Promise<BaselineMetrics> {
  const db = getDb();
  const [findingTotals] = await db
    .select({
      total: count(),
      detected: sql<number>`count(*) filter (where ${findings.detectionState} = 'detected')::int`,
      notDetected: sql<number>`count(*) filter (where ${findings.detectionState} = 'not_detected')::int`,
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
      falsePositive: sql<number>`count(*) filter (where ${findings.status} = 'false_positive')::int`,
      riskAccepted: sql<number>`count(*) filter (where ${findings.status} = 'risk_accepted')::int`,
      duplicate: sql<number>`count(*) filter (where ${findings.status} = 'duplicate')::int`,
      ignored: sql<number>`count(*) filter (where ${findings.status} = 'ignored')::int`,
      notAssessed: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'not_assessed')::int`,
      unverified: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'unverified')::int`,
      verified: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'verified')::int`,
      blocked: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'blocked')::int`,
      failed: sql<number>`count(*) filter (where ${findings.verificationStatus} = 'failed')::int`,
    })
    .from(findings);

  const [vulnTotals] = await db
    .select({ total: count() })
    .from(vulnerabilities)
    .where(sql`${vulnerabilities.mergedIntoId} IS NULL`);

  const links = await db
    .select({ state: findingLinks.state, total: count() })
    .from(findingLinks)
    .groupBy(findingLinks.state);
  const linkByState = new Map(links.map((row) => [row.state, Number(row.total)]));

  const [reopen] = await db
    .select({ total: count() })
    .from(findingEvents)
    .where(eq(findingEvents.kind, "regressed"));

  const findingsTotal = Number(findingTotals?.total ?? 0);
  const detected = Number(findingTotals?.detected ?? 0);
  const vulnerabilitiesTotal = Number(vulnTotals?.total ?? 0);

  return {
    metrics_version: 1,
    generated_at: new Date().toISOString(),
    findings_total: findingsTotal,
    detected_findings: detected,
    vulnerabilities_total: vulnerabilitiesTotal,
    raw_to_unique_ratio: vulnerabilitiesTotal > 0 ? Number((detected / vulnerabilitiesTotal).toFixed(3)) : null,
    by_severity: {
      critical: Number(findingTotals?.critical ?? 0),
      high: Number(findingTotals?.high ?? 0),
      medium: Number(findingTotals?.medium ?? 0),
      low: Number(findingTotals?.low ?? 0),
      info: Number(findingTotals?.info ?? 0),
      unscored: Number(findingTotals?.unscored ?? 0),
    },
    by_status: {
      open: Number(findingTotals?.open ?? 0),
      confirmed: Number(findingTotals?.confirmed ?? 0),
      in_progress: Number(findingTotals?.inProgress ?? 0),
      fixed: Number(findingTotals?.fixed ?? 0),
      resolved: Number(findingTotals?.resolved ?? 0),
      false_positive: Number(findingTotals?.falsePositive ?? 0),
      risk_accepted: Number(findingTotals?.riskAccepted ?? 0),
      duplicate: Number(findingTotals?.duplicate ?? 0),
      ignored: Number(findingTotals?.ignored ?? 0),
    },
    by_verification: {
      not_assessed: Number(findingTotals?.notAssessed ?? 0),
      unverified: Number(findingTotals?.unverified ?? 0),
      verified: Number(findingTotals?.verified ?? 0),
      blocked: Number(findingTotals?.blocked ?? 0),
      failed: Number(findingTotals?.failed ?? 0),
    },
    not_detected: Number(findingTotals?.notDetected ?? 0),
    link_suggestions: {
      suggested: linkByState.get("suggested") ?? 0,
      accepted: linkByState.get("accepted") ?? 0,
      dismissed: linkByState.get("dismissed") ?? 0,
    },
    reopened_events: Number(reopen?.total ?? 0),
  };
}

export interface MetricsFilters {
  campaign?: string;
  target?: string;
  from?: Date;
  to?: Date;
}

function pct(numerator: number, denominator: number): number | null {
  return denominator > 0 ? Number((numerator / denominator).toFixed(4)) : null;
}

function median(values: number[]): number | null {
  if (!values.length) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return Number((sorted.length % 2 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2).toFixed(2));
}

function severityWeight(bucket: unknown): number {
  switch (bucket) {
    case "critical":
      return 10;
    case "high":
      return 5;
    case "medium":
      return 2;
    case "low":
      return 1;
    case "info":
      return 0.5;
    default:
      return 0;
  }
}

export async function getMetrics(filters: MetricsFilters = {}) {
  const db = getDb();
  const now = new Date();
  const from = filters.from ?? new Date(now.getTime() - 90 * 24 * 3600_000);
  const to = filters.to ?? now;

  const scopeConditions = [];
  if (filters.campaign) scopeConditions.push(eq(campaigns.slug, filters.campaign));
  if (filters.target) scopeConditions.push(eq(targets.slug, filters.target));

  const vulnRows = await db
    .select({
      vulnerability: vulnerabilities,
      packet: decisionPackets,
      target: targets,
      campaign: campaigns,
    })
    .from(vulnerabilities)
    .innerJoin(targets, eq(vulnerabilities.targetId, targets.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .leftJoin(decisionPackets, eq(decisionPackets.vulnerabilityId, vulnerabilities.id))
    .where(
      scopeConditions.length
        ? and(sql`${vulnerabilities.mergedIntoId} IS NULL`, ...scopeConditions)
        : sql`${vulnerabilities.mergedIntoId} IS NULL`,
    );

  const vulnIds = new Set(vulnRows.map((row) => row.vulnerability.id));
  const activeRows = vulnRows.filter((row) => {
    if (!row.packet) return false;
    return (row.packet.lifecycle === "active" || row.packet.lifecycle === "verify") && row.packet.lane !== "accept";
  });

  const activeCount = activeRows.length;
  const owned = activeRows.filter((row) => Boolean(row.packet?.owner)).length;
  const actionable = activeRows.filter((row) => {
    const action = (row.packet?.recommendedAction ?? {}) as Record<string, unknown>;
    return typeof action.type === "string" && action.type !== "investigate" && typeof action.summary === "string" && action.summary.trim().length > 0;
  }).length;

  const activeIds = activeRows.map((row) => row.vulnerability.id);
  const contextRows = activeIds.length
    ? await db
        .select()
        .from(vulnerabilityContext)
        .where(sql`${vulnerabilityContext.vulnerabilityId} IN (${sql.join(activeIds.map((id) => sql`${id}`), sql`, `)})`)
    : [];
  const enriched = contextRows.filter(
    (row) => row.exposure !== "unknown" || row.reachability !== "unknown",
  ).length;

  const findingConditions = [];
  if (filters.campaign) findingConditions.push(eq(campaigns.slug, filters.campaign));
  if (filters.target) findingConditions.push(eq(targets.slug, filters.target));
  const [findingTotals] = await db
    .select({
      total: count(),
      detected: sql<number>`count(*) filter (where ${findings.detectionState} = 'detected')::int`,
    })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(findingConditions.length ? and(...findingConditions) : undefined);

  const verificationRows = await db
    .select({
      verification: findingVerifications,
      finding: findings,
    })
    .from(findingVerifications)
    .innerJoin(findings, eq(findingVerifications.findingId, findings.id))
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(
      and(
        gte(findingVerifications.createdAt, from),
        lte(findingVerifications.createdAt, to),
        ...findingConditions,
      ),
    );
  const verifiedBacked = verificationRows.filter(
    (row) => row.verification.result === "verified" && row.verification.coverageOk === true,
  );
  const verifiedOrFailed = verificationRows.filter(
    (row) => row.verification.result === "verified" || row.verification.result === "failed",
  );

  const feedbackRows = await db
    .select()
    .from(feedbackEvents)
    .where(and(gte(feedbackEvents.createdAt, new Date(from.getTime() - 30 * 24 * 3600_000)), lte(feedbackEvents.createdAt, to)));
  const scopedFeedback = feedbackRows.filter(
    (row) => (row.vulnerabilityId && vulnIds.has(row.vulnerabilityId)) || (row.findingId && verifiedBacked.some((v) => v.finding.id === row.findingId)),
  );

  const verificationsByFinding = new Map<string, Date[]>();
  for (const row of feedbackRows) {
    if (row.kind !== "verification_verified" || !row.findingId) continue;
    if (row.createdAt < from) continue;
    const list = verificationsByFinding.get(row.findingId) ?? [];
    list.push(row.createdAt);
    verificationsByFinding.set(row.findingId, list);
  }
  const verifiedFindingIds = new Set(verificationsByFinding.keys());
  const closedFindings = new Set<string>();
  for (const row of feedbackRows) {
    if ((row.kind !== "regression" && row.kind !== "reopen") || !row.findingId) continue;
    const verifiedTimes = verificationsByFinding.get(row.findingId);
    if (!verifiedTimes) continue;
    for (const verifiedAt of verifiedTimes) {
      const delta = row.createdAt.getTime() - verifiedAt.getTime();
      if (delta >= 0 && delta <= 30 * 24 * 3600_000) {
        closedFindings.add(row.findingId);
        break;
      }
    }
  }

  const regressionCount = feedbackRows.filter(
    (row) => (row.kind === "regression" || row.kind === "reopen") && (!row.vulnerabilityId || vulnIds.has(row.vulnerabilityId)),
  ).length;
  const merges = feedbackRows.filter((row) => row.kind === "merge").length;
  const splits = feedbackRows.filter((row) => row.kind === "split").length;

  const verifiedAtByVuln = new Map<string, Date>();
  for (const row of feedbackRows) {
    if (row.kind !== "verification_verified" || !row.vulnerabilityId) continue;
    const existing = verifiedAtByVuln.get(row.vulnerabilityId);
    if (!existing || row.createdAt < existing) verifiedAtByVuln.set(row.vulnerabilityId, row.createdAt);
  }

  const kevExposed = vulnRows.filter((row) => {
    if (!row.packet) return false;
    const factors = (row.packet.factors ?? {}) as Record<string, { bucket?: string }>;
    return (
      factors["exploitability.kev"]?.bucket === "yes" &&
      ["internet", "authenticated"].includes(factors.exposure?.bucket ?? "")
    );
  });
  const kevMttmHours: number[] = [];
  for (const row of kevExposed) {
    const verifiedAt = verifiedAtByVuln.get(row.vulnerability.id);
    if (!verifiedAt) continue;
    const hours = (verifiedAt.getTime() - row.vulnerability.createdAt.getTime()) / 3600_000;
    if (hours >= 0) kevMttmHours.push(hours);
  }

  const resolvedInWindow = vulnRows.filter((row) => {
    const verifiedAt = verifiedAtByVuln.get(row.vulnerability.id);
    return verifiedAt && verifiedAt >= from && verifiedAt <= to;
  });
  const riskWeightedResolved = resolvedInWindow.reduce(
    (sum, row) => sum + severityWeight(row.packet?.factors && ((row.packet.factors as Record<string, { bucket?: string }>).severity?.bucket)),
    0,
  );

  const planRows = await db
    .select({ plan: remediationPlans, target: targets, campaign: campaigns })
    .from(remediationPlans)
    .innerJoin(targets, eq(remediationPlans.targetId, targets.id))
    .innerJoin(vulnerabilities, eq(remediationPlans.vulnerabilityId, vulnerabilities.id))
    .innerJoin(campaigns, eq(vulnerabilities.campaignId, campaigns.id))
    .where(and(eq(remediationPlans.status, "completed"), gte(remediationPlans.updatedAt, from), lte(remediationPlans.updatedAt, to)));
  const scopedPlans = filters.campaign || filters.target
    ? planRows.filter(
        (row) =>
          (!filters.campaign || row.campaign.slug === filters.campaign) &&
          (!filters.target || row.target.slug === filters.target),
      )
    : planRows;
  const effortMinutes = scopedPlans.reduce((sum, row) => sum + (row.plan.actualEffortMinutes ?? 0), 0);
  const effortHours = effortMinutes / 60;
  const vulnsWithEffort = new Set(
    scopedPlans
      .filter((row) => (row.plan.actualEffortMinutes ?? 0) > 0)
      .map((row) => row.plan.vulnerabilityId),
  ).size;

  const openFindings = await db
    .select({ createdAt: findings.createdAt })
    .from(findings)
    .innerJoin(targets, eq(findings.targetId, targets.id))
    .innerJoin(campaigns, eq(findings.campaignId, campaigns.id))
    .where(
      and(
        sql`${findings.status} IN ('open','confirmed','in_progress')`,
        ...findingConditions,
      ),
    );

  const detectedFindings = Number(findingTotals?.detected ?? 0);
  const vulnerabilitiesTotal = vulnRows.length;

  return {
    metrics_version: 1,
    generated_at: now.toISOString(),
    window: { from: from.toISOString(), to: to.toISOString(), scope: { campaign: filters.campaign ?? null, target: filters.target ?? null } },
    caveats: [
      "Effort-normalized risk is reported only where remediation plans recorded actual_effort_minutes; check effort_coverage_percent.",
      "Verified fix rate counts only verification rows with coverage_ok=true over the denominator of verified+failed verifications.",
      "KEV/exposed MTTR uses vulnerability first-seen to first verification_verified feedback event; unresolved KEV items are excluded from the median.",
    ],
    findings_total: Number(findingTotals?.total ?? 0),
    detected_findings: detectedFindings,
    vulnerabilities_total: vulnerabilitiesTotal,
    active_vulnerabilities: activeCount,
    raw_to_unique_ratio: vulnerabilitiesTotal > 0 ? Number((detectedFindings / vulnerabilitiesTotal).toFixed(3)) : null,
    verified_fix_rate: pct(verifiedBacked.length, verifiedOrFailed.length),
    false_closure_rate: pct(closedFindings.size, verifiedFindingIds.size),
    reopen_rate: pct(regressionCount, vulnRows.length),
    merge_precision: merges > 0 ? Number((Math.max(0, merges - splits) / merges).toFixed(3)) : null,
    merge_counts: { merges, splits },
    queue_owner_coverage: pct(owned, activeCount),
    queue_action_coverage: pct(actionable, activeCount),
    enrichment_coverage: pct(enriched, activeCount),
    kev_exposed_mttm_hours: median(kevMttmHours),
    kev_exposed_count: kevExposed.length,
    kev_exposed_resolved_count: kevMttmHours.length,
    risk_weighted_resolved: Number(riskWeightedResolved.toFixed(2)),
    effort_hours_recorded: Number(effortHours.toFixed(2)),
    weighted_risk_per_effort_hour: effortHours > 0 ? Number((riskWeightedResolved / effortHours).toFixed(3)) : null,
    effort_coverage_percent: pct(vulnsWithEffort, resolvedInWindow.length),
    median_open_finding_age_hours: median(
      openFindings.map((row) => (now.getTime() - row.createdAt.getTime()) / 3600_000),
    ),
  };
}
