import { randomUUID } from "node:crypto";
import { and, eq, gte, inArray } from "drizzle-orm";
import type { FeedbackKind } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import {
  feedbackEvents,
  findingEvents,
  findingLinks,
  findingVerifications,
  findings,
  type JsonRecord,
} from "@/db/schema";

export interface FeedbackInput {
  vulnerabilityId?: string | null;
  findingId?: string | null;
  kind: FeedbackKind;
  actor: Actor;
  payload?: JsonRecord;
  dedupeKey?: string | null;
}

export function buildFeedbackRow(input: FeedbackInput) {
  return {
    id: randomUUID(),
    vulnerabilityId: input.vulnerabilityId ?? null,
    findingId: input.findingId ?? null,
    kind: input.kind,
    actorType: input.actor.type,
    actorId: input.actor.id ?? null,
    actorLabel: input.actor.label,
    payload: input.payload ?? {},
    dedupeKey: input.dedupeKey ?? null,
  };
}

export async function recordFeedback(input: FeedbackInput): Promise<void> {
  const db = getDb();
  const row = buildFeedbackRow(input);
  if (row.dedupeKey) {
    await db.insert(feedbackEvents).values(row).onConflictDoNothing({ target: feedbackEvents.dedupeKey });
  } else {
    await db.insert(feedbackEvents).values(row);
  }
}

export interface TrustStats {
  tool: string;
  ruleKey: string;
  falsePositive: number;
  positive: number;
  reopen: number;
  sample: number;
  fpRate: number;
  reopenRate: number;
  bucket: "trusted" | "neutral" | "poor" | "unknown";
}

export function trustBucketForCounts(input: { falsePositive: number; positive: number; reopen: number }): TrustStats["bucket"] {
  const sample = input.falsePositive + input.positive;
  if (sample < 5) return "unknown";
  const fpRate = input.falsePositive / sample;
  const reopenRate = input.reopen / Math.max(1, input.positive);
  if (fpRate >= 0.5 || reopenRate >= 0.3) return "poor";
  if (fpRate <= 0.1 && reopenRate <= 0.1) return "trusted";
  return "neutral";
}

export async function computeTrustStats(windowDays = 365): Promise<Map<string, TrustStats>> {
  const db = getDb();
  const since = new Date(Date.now() - windowDays * 24 * 3600_000);
  const rows = await db
    .select({
      kind: feedbackEvents.kind,
      payload: feedbackEvents.payload,
    })
    .from(feedbackEvents)
    .where(
      and(
        gte(feedbackEvents.createdAt, since),
        inArray(feedbackEvents.kind, ["false_positive", "verification_verified", "regression", "reopen"]),
      ),
    );
  const groups = new Map<string, { tool: string; ruleKey: string; fp: number; positive: number; reopen: number }>();
  for (const row of rows) {
    const payload = (row.payload ?? {}) as Record<string, unknown>;
    const tool = typeof payload.tool === "string" ? payload.tool : "unknown";
    const ruleKey = typeof payload.rule_key === "string" ? payload.rule_key : "unknown";
    const key = `${tool}\0${ruleKey}`;
    const group = groups.get(key) ?? { tool, ruleKey, fp: 0, positive: 0, reopen: 0 };
    if (row.kind === "false_positive") group.fp += 1;
    if (row.kind === "verification_verified") group.positive += 1;
    if (row.kind === "regression" || row.kind === "reopen") group.reopen += 1;
    groups.set(key, group);
  }
  const stats = new Map<string, TrustStats>();
  for (const [key, group] of groups) {
    const sample = group.fp + group.positive;
    const statsRow: TrustStats = {
      tool: group.tool,
      ruleKey: group.ruleKey,
      falsePositive: group.fp,
      positive: group.positive,
      reopen: group.reopen,
      sample,
      fpRate: sample ? group.fp / sample : 0,
      reopenRate: group.positive ? group.reopen / group.positive : 0,
      bucket: trustBucketForCounts({
        falsePositive: group.fp,
        positive: group.positive,
        reopen: group.reopen,
      }),
    };
    stats.set(key, statsRow);
  }
  return stats;
}

export async function backfillFeedback(): Promise<{ inserted: number; skipped: number }> {
  const db = getDb();
  let inserted = 0;
  let skipped = 0;

  const insertBackfill = async (input: FeedbackInput) => {
    const row = buildFeedbackRow(input);
    row.payload = { ...row.payload, backfilled: true };
    const result = await db
      .insert(feedbackEvents)
      .values(row)
      .onConflictDoNothing({ target: feedbackEvents.dedupeKey })
      .returning({ id: feedbackEvents.id });
    if (result.length) inserted += 1;
    else skipped += 1;
  };

  const system: Actor = { type: "system", label: "feedback-backfill", scopes: ["read", "write", "ingest"] };

  const statusEvents = await db
    .select({
      event: findingEvents,
      finding: findings,
    })
    .from(findingEvents)
    .innerJoin(findings, eq(findingEvents.findingId, findings.id))
    .where(eq(findingEvents.kind, "status_changed"));
  for (const row of statusEvents) {
    const to = row.event.toStatus ?? "";
    if (!["false_positive", "risk_accepted", "duplicate"].includes(to)) continue;
    const kind = to === "false_positive" ? "false_positive" : to === "risk_accepted" ? "risk_accepted" : "duplicate";
    await insertBackfill({
      vulnerabilityId: row.finding.vulnerabilityId,
      findingId: row.finding.id,
      kind,
      actor: system,
      payload: {
        from: row.event.fromStatus,
        to,
        tool: row.finding.tool,
        rule_key: row.finding.ruleId ?? row.finding.category ?? "unknown",
      },
      dedupeKey: `backfill:event:${row.event.id}`,
    });
  }

  const verifications = await db.select().from(findingVerifications);
  const findingRows = await db.select().from(findings);
  const findingById = new Map(findingRows.map((row) => [row.id, row]));
  for (const verification of verifications) {
    const finding = findingById.get(verification.findingId);
    if (!finding) continue;
    const kind =
      verification.result === "verified"
        ? "verification_verified"
        : verification.result === "failed"
          ? "verification_failed"
          : "verification_blocked";
    await insertBackfill({
      vulnerabilityId: finding.vulnerabilityId,
      findingId: finding.id,
      kind,
      actor: system,
      payload: {
        result: verification.result,
        method: verification.method,
        run_id: verification.runId,
        coverage_ok: verification.coverageOk,
        force: verification.force,
        tool: finding.tool,
        rule_key: finding.ruleId ?? finding.category ?? "unknown",
      },
      dedupeKey: `backfill:verification:${verification.id}`,
    });
  }

  const links = await db.select().from(findingLinks);
  for (const link of links) {
    if (link.state !== "dismissed") continue;
    const finding = findingById.get(link.findingAId);
    if (!finding) continue;
    await insertBackfill({
      vulnerabilityId: finding.vulnerabilityId,
      findingId: finding.id,
      kind: "link_dismissed",
      actor: system,
      payload: { link_id: link.id, tool: finding.tool, rule_key: finding.ruleId ?? finding.category ?? "unknown" },
      dedupeKey: `backfill:link:${link.id}`,
    });
  }

  const regressions = await db.select().from(findingEvents).where(eq(findingEvents.kind, "regressed"));
  for (const event of regressions) {
    const finding = findingById.get(event.findingId);
    if (!finding) continue;
    await insertBackfill({
      vulnerabilityId: finding.vulnerabilityId,
      findingId: finding.id,
      kind: "regression",
      actor: system,
      payload: { event_id: event.id, tool: finding.tool, rule_key: finding.ruleId ?? finding.category ?? "unknown" },
      dedupeKey: `backfill:regression:${event.id}`,
    });
  }

  return { inserted, skipped };
}
