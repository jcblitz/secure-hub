import { randomUUID } from "node:crypto";
import { and, eq, isNull, ne, or, sql } from "drizzle-orm";
import type { ExtractTablesWithRelations } from "drizzle-orm";
import type { NodePgQueryResultHKT } from "drizzle-orm/node-postgres";
import type { PgTransaction } from "drizzle-orm/pg-core";
import {
  LINK_THRESHOLD,
  computeIdentityHash,
  scoreLink,
  type CanonicalFinding,
  type FindingStatus,
  type IngestEnvelope,
  type VerificationStatus,
  IDENTITY_VERSION,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import {
  campaigns,
  feedbackEvents,
  findingEvents,
  findingLinks,
  findingOccurrences,
  findings,
  labels,
  runs,
  targetLabels,
  targets,
  type JsonRecord,
} from "@/db/schema";
import { buildFeedbackRow } from "@/lib/feedback/service";
import type { Actor } from "@/lib/auth/api";
import { ApiError } from "@/lib/http";
import {
  normalizedFindingColumns,
  resolveVulnerabilityForFinding,
} from "@/lib/vulnerabilities/service";
import { recomputeVulnerabilities } from "@/lib/decisions/packets";
import { storeRunCoverage } from "@/lib/coverage/service";

type Tx = PgTransaction<NodePgQueryResultHKT, typeof import("@/db/schema"), ExtractTablesWithRelations<typeof import("@/db/schema")>>;

export interface IngestCounts {
  created: number;
  updated: number;
  unchanged: number;
  notDetected: number;
  reopened: number;
  linksSuggested: number;
}

export interface IngestResult {
  runId: string;
  targetId: string;
  campaignId: string;
  counts: IngestCounts;
}

function parseDate(value: string | undefined): Date | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? undefined : date;
}

async function resolveTarget(tx: Tx, envelope: IngestEnvelope) {
  const existing = await tx.select().from(targets).where(eq(targets.slug, envelope.target.slug)).limit(1);
  let target = existing[0];
  if (!target) {
    if (!envelope.target.create) {
      throw new ApiError(
        400,
        "target_not_found",
        `Target "${envelope.target.slug}" does not exist. Create it or pass target.create=true.`,
      );
    }
    const id = randomUUID();
    const inserted = await tx
      .insert(targets)
      .values({
        id,
        slug: envelope.target.slug,
        name: envelope.target.name ?? envelope.target.slug,
        kind: envelope.target.kind ?? "other",
        externalRef: envelope.target.external_ref,
        description: envelope.target.description,
        criticality: envelope.target.criticality ?? "unknown",
        owner: envelope.target.owner ?? null,
        environment: envelope.target.environment ?? "unknown",
      })
      .returning();
    target = inserted[0]!;
  }

  for (const name of envelope.target.labels ?? []) {
    const inserted = await tx
      .insert(labels)
      .values({ id: randomUUID(), name })
      .onConflictDoNothing({ target: labels.name })
      .returning({ id: labels.id });
    const labelId =
      inserted[0]?.id ??
      (await tx.select({ id: labels.id }).from(labels).where(eq(labels.name, name)).limit(1))[0]?.id;
    if (labelId) {
      await tx
        .insert(targetLabels)
        .values({ targetId: target.id, labelId })
        .onConflictDoNothing();
    }
  }

  return target;
}

async function resolveCampaign(tx: Tx, envelope: IngestEnvelope) {
  const existing = await tx.select().from(campaigns).where(eq(campaigns.slug, envelope.campaign)).limit(1);
  if (existing[0]) return existing[0];
  if (envelope.campaign !== "main" && !envelope.campaign_create) {
    throw new ApiError(
      400,
      "campaign_not_found",
      `Campaign "${envelope.campaign}" does not exist. Create it or pass campaign_create=true.`,
    );
  }
  const id = randomUUID();
  const inserted = await tx
    .insert(campaigns)
    .values({
      id,
      slug: envelope.campaign,
      name: envelope.campaign === "main" ? "main" : envelope.campaign,
      description: envelope.campaign === "main" ? "Default campaign" : null,
      isDefault: envelope.campaign === "main",
    })
    .returning();
  return inserted[0]!;
}

async function insertEvent(
  tx: Tx,
  input: {
    findingId: string;
    kind: string;
    actorType: "user" | "token" | "system";
    actorId?: string | null;
    actorLabel?: string | null;
    fromStatus?: string | null;
    toStatus?: string | null;
    fromVerification?: string | null;
    toVerification?: string | null;
    note?: string | null;
    metadata?: JsonRecord;
  },
): Promise<void> {
  await tx.insert(findingEvents).values({
    id: randomUUID(),
    findingId: input.findingId,
    kind: input.kind,
    actorType: input.actorType,
    actorId: input.actorId ?? null,
    actorLabel: input.actorLabel ?? null,
    fromStatus: input.fromStatus ?? null,
    toStatus: input.toStatus ?? null,
    fromVerification: input.fromVerification ?? null,
    toVerification: input.toVerification ?? null,
    note: input.note ?? null,
    metadata: input.metadata,
  });
}

function actorFields(actor: Actor) {
  return {
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
  };
}

interface LinkCandidate {
  id: string;
  tool: string;
  title: string;
  category: string | null;
  cwe: string[];
  description: string | null;
  location: JsonRecord | null;
  assets: JsonRecord[] | null;
}

async function suggestLinks(
  tx: Tx,
  targetId: string,
  campaignId: string,
  tool: string,
  touched: Array<{ id: string; title: string; category: string | null; cwe: string[]; description: string | null; location: JsonRecord | null; assets: JsonRecord[] | null }>,
): Promise<number> {
  if (!touched.length) return 0;

  const candidates = (await tx
    .select({
      id: findings.id,
      tool: findings.tool,
      title: findings.title,
      category: findings.category,
      cwe: findings.cwe,
      description: findings.description,
      location: findings.location,
      assets: findings.assets,
    })
    .from(findings)
    .where(
      and(
        eq(findings.targetId, targetId),
        eq(findings.campaignId, campaignId),
        ne(findings.tool, tool),
        eq(findings.detectionState, "detected"),
      ),
    )
    .limit(500)) as LinkCandidate[];

  if (!candidates.length) return 0;

  let count = 0;
  for (const finding of touched.slice(0, 500)) {
    for (const candidate of candidates) {
      const score = scoreLink(
        {
          id: finding.id,
          tool,
          title: finding.title,
          category: finding.category,
          cwe: finding.cwe,
          description: finding.description,
          location: finding.location,
          assets: finding.assets,
        },
        {
          id: candidate.id,
          tool: candidate.tool,
          title: candidate.title,
          category: candidate.category,
          cwe: candidate.cwe,
          description: candidate.description,
          location: candidate.location,
          assets: candidate.assets,
        },
      );
      if (score.score < LINK_THRESHOLD) continue;
      const [a, b] = finding.id < candidate.id ? [finding.id, candidate.id] : [candidate.id, finding.id];
      const inserted = await tx
        .insert(findingLinks)
        .values({
          id: randomUUID(),
          findingAId: a,
          findingBId: b,
          kind: "probable_duplicate",
          state: "suggested",
          score: score.score,
          reasons: score.reasons,
        })
        .onConflictDoNothing({ target: [findingLinks.findingAId, findingLinks.findingBId] })
        .returning({ id: findingLinks.id });
      if (inserted.length) count += 1;
    }
  }
  return count;
}

function adoptStatus(
  existing: { status: FindingStatus; statusSource: "ingest" | "hub" },
  hint: FindingStatus | undefined,
): FindingStatus {
  if (!hint) return existing.status;
  return existing.statusSource === "ingest" ? hint : existing.status;
}

function adoptVerification(
  existing: { verificationStatus: VerificationStatus; verificationSource: "ingest" | "hub" },
  hint: VerificationStatus | undefined,
): VerificationStatus {
  if (!hint) return existing.verificationStatus;
  return existing.verificationSource === "ingest" ? hint : existing.verificationStatus;
}

export async function ingestEnvelope(envelope: IngestEnvelope, actor: Actor): Promise<IngestResult> {
  const db = getDb();
  const touchedVulnerabilities = new Set<string>();
  const result = await db.transaction(async (tx) => {
    const target = await resolveTarget(tx, envelope);
    const campaign = await resolveCampaign(tx, envelope);

    const lockKey = `${target.id}:${campaign.id}:${envelope.tool}`;
    await tx.execute(sql`SELECT pg_advisory_xact_lock(hashtextextended(${lockKey}, 0))`);

    const runExternal = envelope.run.external_id;
    const existingRunRows = await tx
      .select()
      .from(runs)
      .where(
        and(
          eq(runs.tool, envelope.tool),
          eq(runs.targetId, target.id),
          eq(runs.campaignId, campaign.id),
          eq(runs.externalId, runExternal),
        ),
      )
      .limit(1);
    const existingRun = existingRunRows[0];

    let runId: string;
    if (existingRun) {
      runId = existingRun.id;
      await tx
        .update(runs)
        .set({
          toolVersion: envelope.tool_version ?? existingRun.toolVersion,
          sourceRef: envelope.run.source_ref ?? existingRun.sourceRef,
          status: envelope.run.status,
          startedAt: parseDate(envelope.run.started_at) ?? existingRun.startedAt,
          completedAt: parseDate(envelope.run.completed_at) ?? existingRun.completedAt,
          scope: envelope.run.scope ?? existingRun.scope,
          metadata: envelope.metadata ?? existingRun.metadata,
          error: envelope.run.error ?? existingRun.error,
        })
        .where(eq(runs.id, runId));
    } else {
      runId = randomUUID();
      await tx.insert(runs).values({
        id: runId,
        tool: envelope.tool,
        toolVersion: envelope.tool_version,
        targetId: target.id,
        campaignId: campaign.id,
        externalId: runExternal,
        sourceRef: envelope.run.source_ref,
        status: envelope.run.status,
        startedAt: parseDate(envelope.run.started_at),
        completedAt: parseDate(envelope.run.completed_at),
        scope: envelope.run.scope,
        metadata: envelope.metadata,
        error: envelope.run.error,
      });
    }

    await storeRunCoverage(tx, runId, {
      coverage: envelope.run.coverage,
      scope: envelope.run.scope,
      tool: envelope.tool,
    });

    const explicitNotDetected = new Set(envelope.not_detected_fingerprints ?? []);
    const counts: IngestCounts = {
      created: 0,
      updated: 0,
      unchanged: 0,
      notDetected: 0,
      reopened: 0,
      linksSuggested: 0,
    };
    const touchedForLinks: Array<{
      id: string;
      title: string;
      category: string | null;
      cwe: string[];
      description: string | null;
      location: JsonRecord | null;
      assets: JsonRecord[] | null;
    }> = [];

    for (const finding of envelope.findings) {
      const location = (finding.location ?? null) as JsonRecord | null;
      const identityHash = computeIdentityHash({
        tool: envelope.tool,
        sourceFingerprint: finding.source_fingerprint ?? finding.source_id,
        location: finding.location,
        category: finding.category,
        title: finding.title,
      });
      const sourceKey = finding.source_id ?? finding.source_fingerprint ?? identityHash;
      const explicitlyMissing =
        explicitNotDetected.has(sourceKey) ||
        (finding.source_fingerprint ? explicitNotDetected.has(finding.source_fingerprint) : false);
      const detected = !explicitlyMissing;

      const existingRows = await tx
        .select()
        .from(findings)
        .where(
          and(
            eq(findings.targetId, target.id),
            eq(findings.campaignId, campaign.id),
            eq(findings.identityHash, identityHash),
          ),
        )
        .limit(1);
      const existing = existingRows[0];
      const now = new Date();

      if (!existing) {
        const id = randomUUID();
        const status = finding.status_hint ?? "open";
        const verification = finding.verification_hint ?? "not_assessed";
        const normalized = normalizedFindingColumns(finding);
        const vulnerabilityId = await resolveVulnerabilityForFinding(tx, {
          targetId: target.id,
          campaignId: campaign.id,
          tool: envelope.tool,
          identityHash,
          aliasKey: finding.source_fingerprint ?? finding.source_id ?? identityHash,
          finding,
          location,
        });
        touchedVulnerabilities.add(vulnerabilityId);
        await tx.insert(findings).values({
          id,
          targetId: target.id,
          campaignId: campaign.id,
          tool: envelope.tool,
          identityHash,
          identityVersion: IDENTITY_VERSION,
          vulnerabilityId,
          sourceFingerprint: finding.source_fingerprint ?? finding.source_id ?? null,
          sourceId: finding.source_id ?? null,
          title: finding.title,
          description: finding.description ?? "",
          rootCause: finding.root_cause ?? null,
          intendedBehavior: finding.intended_behavior ?? null,
          impact: finding.impact ?? null,
          category: finding.category ?? null,
          cwe: normalized.cwe,
          advisoryIds: normalized.advisoryIds,
          ruleId: normalized.ruleId,
          fix: normalized.fix,
          severity: finding.severity,
          confidence: finding.confidence ?? null,
          status,
          statusSource: "ingest",
          verificationStatus: verification,
          verificationSource: "ingest",
          detectionState: detected ? "detected" : "not_detected",
          notDetectedSince: detected ? null : now,
          firstSeenRunId: runId,
          lastSeenRunId: detected ? runId : null,
          lastSeenAt: detected ? now : null,
          location,
          assets: finding.assets ?? null,
          evidence: finding.evidence ?? null,
          execution: finding.execution ?? null,
          remediation: finding.remediation ?? null,
          conditions: finding.conditions ?? null,
          severityDetail: finding.severity_detail ?? null,
          sourceVerdict: finding.source_verdict ?? null,
          sourceMetadata: {
            ...(finding.source_metadata ?? {}),
            run_external_id: runExternal,
            source_ref: envelope.run.source_ref ?? null,
          },
        });
        await insertEvent(tx, {
          findingId: id,
          kind: "created",
          ...actorFields(actor),
          toStatus: status,
          toVerification: verification,
          metadata: {
            tool: envelope.tool,
            run_id: runId,
            source_verdict: finding.source_verdict ?? null,
            detected,
          },
        });
        if (!detected) {
          await insertEvent(tx, {
            findingId: id,
            kind: "not_detected",
            actorType: "system",
            metadata: { run_id: runId, source: "adapter_not_detected_list" },
          });
          counts.notDetected += 1;
        }
        await tx
          .insert(findingOccurrences)
          .values({
            id: randomUUID(),
            findingId: id,
            runId,
            sourceId: sourceKey,
            detected,
            raw: finding.raw ?? null,
          })
          .onConflictDoUpdate({
            target: [findingOccurrences.runId, findingOccurrences.sourceId],
            set: { findingId: id, detected, raw: finding.raw ?? null },
          });
        counts.created += 1;
        touchedForLinks.push({
          id,
          title: finding.title,
          category: finding.category ?? null,
          cwe: finding.cwe ?? [],
          description: finding.description ?? null,
          location,
          assets: (finding.assets ?? null) as JsonRecord[] | null,
        });
        continue;
      }

      const nextStatus = adoptStatus(existing, finding.status_hint);
      const nextVerification = adoptVerification(existing, finding.verification_hint);
      let finalStatus = nextStatus;
      let finalVerification = nextVerification;
      let statusSource = existing.statusSource;
      let verificationSource = existing.verificationSource;

      if (detected && existing.detectionState === "not_detected") {
        await insertEvent(tx, {
          findingId: existing.id,
          kind: "re_detected",
          actorType: "system",
          metadata: { run_id: runId },
        });
      }

      // A source scan that actively reports the defect must not leave a finding
      // sitting in "fixed" or "verified". A tool status that itself says fixed
      // (e.g. a historical ARTEX record) is not an active report.
      const activeSourceReport =
        finding.status_hint === "open" ||
        finding.status_hint === "confirmed" ||
        finding.status_hint === "in_progress";
      const stillClosed =
        finalStatus === "fixed" || finalStatus === "resolved" || finalVerification === "verified";
      if (detected && activeSourceReport && stillClosed) {
        const fromStatus = finalStatus;
        const fromVerification = finalVerification;
        finalStatus = "confirmed";
        finalVerification = "unverified";
        statusSource = "hub";
        verificationSource = "hub";
        counts.reopened += 1;
        await insertEvent(tx, {
          findingId: existing.id,
          kind: "regressed",
          actorType: "system",
          fromStatus,
          toStatus: finalStatus,
          fromVerification,
          toVerification: finalVerification,
          note: "The source tool still reports this finding after it was marked fixed or verified.",
          metadata: { run_id: runId },
        });
        await tx.insert(feedbackEvents).values(
          buildFeedbackRow({
            vulnerabilityId: existing.vulnerabilityId,
            findingId: existing.id,
            kind: "regression",
            actor: { type: "system", label: "ingest-regression", scopes: ["ingest"] },
            payload: {
              run_id: runId,
              tool: existing.tool,
              rule_key: existing.ruleId ?? existing.category ?? "unknown",
            },
          }),
        );
      }

      if (finalStatus !== existing.status) {
        await insertEvent(tx, {
          findingId: existing.id,
          kind: "status_changed",
          ...actorFields(actor),
          fromStatus: existing.status,
          toStatus: finalStatus,
          metadata: { source: "ingest", run_id: runId },
        });
      }
      if (finalVerification !== existing.verificationStatus) {
        await insertEvent(tx, {
          findingId: existing.id,
          kind: "verification_changed",
          ...actorFields(actor),
          fromVerification: existing.verificationStatus,
          toVerification: finalVerification,
          metadata: { source: "ingest", run_id: runId },
        });
      }

      const nextDetectionState = detected ? "detected" : "not_detected";
      if (!detected && existing.detectionState === "detected") {
        await insertEvent(tx, {
          findingId: existing.id,
          kind: "not_detected",
          actorType: "system",
          metadata: { run_id: runId, source: "adapter_not_detected_list" },
        });
        counts.notDetected += 1;
      }

      const unchanged =
        existing.title === finding.title &&
        existing.description === (finding.description ?? existing.description) &&
        existing.severity === finding.severity &&
        existing.status === finalStatus &&
        existing.verificationStatus === finalVerification &&
        existing.detectionState === nextDetectionState;

      touchedVulnerabilities.add(existing.vulnerabilityId);
      const normalized = normalizedFindingColumns(finding);
      await tx
        .update(findings)
        .set({
          sourceFingerprint: finding.source_fingerprint ?? existing.sourceFingerprint,
          sourceId: finding.source_id ?? existing.sourceId,
          title: finding.title,
          description: finding.description || existing.description,
          rootCause: finding.root_cause ?? existing.rootCause,
          intendedBehavior: finding.intended_behavior ?? existing.intendedBehavior,
          impact: finding.impact ?? existing.impact,
          category: finding.category ?? existing.category,
          cwe: normalized.cwe.length ? normalized.cwe : existing.cwe,
          advisoryIds: normalized.advisoryIds.length ? normalized.advisoryIds : existing.advisoryIds,
          ruleId: normalized.ruleId ?? existing.ruleId,
          fix: normalized.fix ?? existing.fix,
          severity: finding.severity,
          confidence: finding.confidence ?? existing.confidence,
          status: finalStatus,
          statusSource,
          verificationStatus: finalVerification,
          verificationSource,
          detectionState: nextDetectionState,
          notDetectedSince: detected ? null : existing.notDetectedSince ?? now,
          lastSeenRunId: detected ? runId : existing.lastSeenRunId,
          lastSeenAt: detected ? now : existing.lastSeenAt,
          location: finding.location ? location : existing.location,
          assets: finding.assets ?? existing.assets,
          evidence: finding.evidence ?? existing.evidence,
          execution: finding.execution ?? existing.execution,
          remediation: finding.remediation ?? existing.remediation,
          conditions: finding.conditions ?? existing.conditions,
          severityDetail: finding.severity_detail ?? existing.severityDetail,
          sourceVerdict: finding.source_verdict ?? existing.sourceVerdict,
          sourceMetadata: {
            ...(existing.sourceMetadata ?? {}),
            ...(finding.source_metadata ?? {}),
            run_external_id: runExternal,
            source_ref: envelope.run.source_ref ?? null,
          },
          updatedAt: now,
        })
        .where(eq(findings.id, existing.id));

      await tx
        .insert(findingOccurrences)
        .values({
          id: randomUUID(),
          findingId: existing.id,
          runId,
          sourceId: sourceKey,
          detected,
          raw: finding.raw ?? null,
        })
        .onConflictDoUpdate({
          target: [findingOccurrences.runId, findingOccurrences.sourceId],
          set: { findingId: existing.id, detected, raw: finding.raw ?? null },
        });

      if (unchanged) counts.unchanged += 1;
      else counts.updated += 1;

      if (detected) {
        touchedForLinks.push({
          id: existing.id,
          title: finding.title,
          category: finding.category ?? existing.category,
          cwe: finding.cwe?.length ? finding.cwe : existing.cwe,
          description: finding.description ?? existing.description,
          location,
          assets: (finding.assets ?? existing.assets) as JsonRecord[] | null,
        });
      }
    }

    if (envelope.run.status === "complete") {
      const missing = await tx
        .select({
          id: findings.id,
          notDetectedSince: findings.notDetectedSince,
        })
        .from(findings)
        .where(
          and(
            eq(findings.targetId, target.id),
            eq(findings.campaignId, campaign.id),
            eq(findings.tool, envelope.tool),
            eq(findings.detectionState, "detected"),
            or(isNull(findings.lastSeenRunId), ne(findings.lastSeenRunId, runId)),
          ),
        );

      for (const finding of missing) {
        const now = new Date();
        await tx
          .update(findings)
          .set({
            detectionState: "not_detected",
            notDetectedSince: finding.notDetectedSince ?? now,
            updatedAt: now,
          })
          .where(eq(findings.id, finding.id));
        await insertEvent(tx, {
          findingId: finding.id,
          kind: "not_detected",
          actorType: "system",
          metadata: { run_id: runId, source: "reconciliation" },
        });
        counts.notDetected += 1;
      }
    }

    counts.linksSuggested = await suggestLinks(tx, target.id, campaign.id, envelope.tool, touchedForLinks);

    const summary = {
      ...(envelope.run.summary ?? {}),
      ingest: counts,
      tool_version: envelope.tool_version ?? null,
      campaign: campaign.slug,
      target: target.slug,
    };
    await tx.update(runs).set({ summary }).where(eq(runs.id, runId));

    return {
      runId,
      targetId: target.id,
      campaignId: campaign.id,
      counts,
    };
  });
  if (touchedVulnerabilities.size) {
    await recomputeVulnerabilities([...touchedVulnerabilities]);
  }
  return result;
}
