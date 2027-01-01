import { randomUUID } from "node:crypto";
import { and, eq, inArray } from "drizzle-orm";
import type { ExtractTablesWithRelations } from "drizzle-orm";
import type { NodePgQueryResultHKT } from "drizzle-orm/node-postgres";
import type { PgTransaction } from "drizzle-orm/pg-core";
import {
  IDENTITY_VERSION,
  findingSubjectRefs,
  normalizeAdvisoryIds,
  normalizeCweIds,
  normalizeText,
  sha256Hex,
  type CanonicalFinding,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import { ApiError } from "@/lib/http";
import {
  decisionPackets,
  feedbackEvents,
  findings,
  vulnerabilityAliases,
  vulnerabilityEvents,
  vulnerabilities,
  type JsonRecord,
} from "@/db/schema";
import { buildFeedbackRow } from "@/lib/feedback/service";

type Tx = PgTransaction<
  NodePgQueryResultHKT,
  typeof import("@/db/schema"),
  ExtractTablesWithRelations<typeof import("@/db/schema")>
>;

export interface ResolveVulnerabilityInput {
  targetId: string;
  campaignId: string;
  tool: string;
  identityHash: string;
  aliasKey?: string;
  finding: CanonicalFinding;
  location: JsonRecord | null;
}

function subjectKeyFor(location: JsonRecord | null, finding: CanonicalFinding): string | null {
  const refs = findingSubjectRefs({
    location,
    assets: finding.assets,
    evidence: finding.evidence,
  });
  const primary = refs[0];
  return primary ? `${primary.kind}:${primary.key}` : null;
}

function aliasKeyFor(input: { aliasKey?: string; identityHash: string }): string {
  return normalizeText(input.aliasKey ?? input.identityHash);
}

async function followMergedInTx(tx: Tx, id: string): Promise<string> {
  let current = id;
  for (let depth = 0; depth < 10; depth += 1) {
    const rows = await tx
      .select({ id: vulnerabilities.id, mergedIntoId: vulnerabilities.mergedIntoId })
      .from(vulnerabilities)
      .where(eq(vulnerabilities.id, current))
      .limit(1);
    const row = rows[0];
    if (!row || !row.mergedIntoId) return row?.id ?? current;
    current = row.mergedIntoId;
  }
  return current;
}

async function upsertAlias(
  tx: Tx,
  input: { vulnerabilityId: string; targetId: string; campaignId: string; tool: string; aliasKey: string },
): Promise<void> {
  await tx
    .insert(vulnerabilityAliases)
    .values({
      id: randomUUID(),
      vulnerabilityId: input.vulnerabilityId,
      targetId: input.targetId,
      campaignId: input.campaignId,
      tool: input.tool,
      aliasKey: input.aliasKey,
    })
    .onConflictDoUpdate({
      target: [
        vulnerabilityAliases.targetId,
        vulnerabilityAliases.campaignId,
        vulnerabilityAliases.tool,
        vulnerabilityAliases.aliasKey,
      ],
      set: { vulnerabilityId: input.vulnerabilityId },
    });
}

async function createVulnerability(tx: Tx, input: ResolveVulnerabilityInput): Promise<string> {
  const now = new Date();
  const cwe = normalizeCweIds(input.finding.cwe ?? []);
  const id = randomUUID();
  const inserted = await tx
    .insert(vulnerabilities)
    .values({
      id,
      targetId: input.targetId,
      campaignId: input.campaignId,
      identityHash: input.identityHash,
      identityVersion: IDENTITY_VERSION,
      title: input.finding.title,
      summary: input.finding.description ? input.finding.description.slice(0, 2000) : null,
      primaryCwe: cwe[0] ?? null,
      cwe,
      location: input.location,
      subjectKey: subjectKeyFor(input.location, input.finding),
      createdAt: now,
      updatedAt: now,
    })
    .onConflictDoNothing({
      target: [vulnerabilities.targetId, vulnerabilities.campaignId, vulnerabilities.identityHash],
    })
    .returning({ id: vulnerabilities.id });
  if (inserted[0]) return inserted[0].id;
  const existing = await tx
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(
      and(
        eq(vulnerabilities.targetId, input.targetId),
        eq(vulnerabilities.campaignId, input.campaignId),
        eq(vulnerabilities.identityHash, input.identityHash),
      ),
    )
    .limit(1);
  return existing[0]!.id;
}

export async function resolveVulnerabilityForFinding(tx: Tx, input: ResolveVulnerabilityInput): Promise<string> {
  const aliasKey = aliasKeyFor(input);
  const existing = await tx
    .select({ id: vulnerabilities.id })
    .from(vulnerabilities)
    .where(
      and(
        eq(vulnerabilities.targetId, input.targetId),
        eq(vulnerabilities.campaignId, input.campaignId),
        eq(vulnerabilities.identityHash, input.identityHash),
      ),
    )
    .limit(1);
  if (existing[0]) {
    const root = await followMergedInTx(tx, existing[0].id);
    await upsertAlias(tx, {
      vulnerabilityId: root,
      targetId: input.targetId,
      campaignId: input.campaignId,
      tool: input.tool,
      aliasKey,
    });
    return root;
  }

  const aliasRows = await tx
    .select({ vulnerabilityId: vulnerabilityAliases.vulnerabilityId })
    .from(vulnerabilityAliases)
    .where(
      and(
        eq(vulnerabilityAliases.targetId, input.targetId),
        eq(vulnerabilityAliases.campaignId, input.campaignId),
        eq(vulnerabilityAliases.tool, input.tool),
        eq(vulnerabilityAliases.aliasKey, aliasKey),
      ),
    )
    .limit(1);
  if (aliasRows[0]) {
    return followMergedInTx(tx, aliasRows[0].vulnerabilityId);
  }

  const vulnerabilityId = await createVulnerability(tx, input);
  await upsertAlias(tx, {
    vulnerabilityId,
    targetId: input.targetId,
    campaignId: input.campaignId,
    tool: input.tool,
    aliasKey,
  });
  return vulnerabilityId;
}

export function normalizedFindingColumns(finding: CanonicalFinding) {
  return {
    cwe: normalizeCweIds(finding.cwe ?? []),
    advisoryIds: normalizeAdvisoryIds(finding.advisory_ids ?? []),
    ruleId: finding.rule_id ?? null,
    fix: (finding.fix ?? null) as JsonRecord | null,
  };
}

async function insertVulnerabilityEvent(
  tx: Tx,
  input: {
    vulnerabilityId: string;
    kind: string;
    actor: Actor;
    note?: string | null;
    metadata?: JsonRecord;
  },
): Promise<void> {
  await tx.insert(vulnerabilityEvents).values({
    id: randomUUID(),
    vulnerabilityId: input.vulnerabilityId,
    kind: input.kind,
    actorType: input.actor.type,
    actorId: input.actor.id ?? null,
    actorLabel: input.actor.label,
    note: input.note ?? null,
    metadata: input.metadata,
  });
}

async function rootAndResolve(tx: Tx, id: string): Promise<string> {
  return followMergedInTx(tx, id);
}

export async function mergeVulnerabilities(
  actor: Actor,
  requestedCanonicalId: string,
  requestedOtherId: string,
  note?: string,
): Promise<{ canonicalId: string; merged: boolean }> {
  const db = getDb();
  const result = await db.transaction(async (tx) => {
    const canonicalId = await rootAndResolve(tx, requestedCanonicalId);
    const otherId = await rootAndResolve(tx, requestedOtherId);
    if (canonicalId === otherId) return { canonicalId, merged: false };

    const [canonicalRows, otherRows] = await Promise.all([
      tx.select().from(vulnerabilities).where(eq(vulnerabilities.id, canonicalId)).limit(1),
      tx.select().from(vulnerabilities).where(eq(vulnerabilities.id, otherId)).limit(1),
    ]);
    const canonical = canonicalRows[0];
    const other = otherRows[0];
    if (!canonical || !other) throw new ApiError(404, "vulnerability_not_found", "Vulnerability not found");
    if (canonical.targetId !== other.targetId || canonical.campaignId !== other.campaignId) {
      throw new ApiError(409, "cross_target_merge", "Only vulnerabilities in the same target and campaign can merge");
    }
    if (other.mergedIntoId) return { canonicalId, merged: false };

    const mergedCwe = normalizeCweIds([...canonical.cwe, ...other.cwe]);
    await tx
      .update(vulnerabilities)
      .set({
        cwe: mergedCwe,
        primaryCwe: canonical.primaryCwe ?? other.primaryCwe ?? mergedCwe[0] ?? null,
        subjectKey: canonical.subjectKey ?? other.subjectKey,
        updatedAt: new Date(),
      })
      .where(eq(vulnerabilities.id, canonicalId));

    await tx
      .update(findings)
      .set({ vulnerabilityId: canonicalId })
      .where(eq(findings.vulnerabilityId, otherId));

    const otherAliases = await tx
      .select()
      .from(vulnerabilityAliases)
      .where(eq(vulnerabilityAliases.vulnerabilityId, otherId));
    for (const alias of otherAliases) {
      await upsertAlias(tx, {
        vulnerabilityId: canonicalId,
        targetId: alias.targetId,
        campaignId: alias.campaignId,
        tool: alias.tool,
        aliasKey: alias.aliasKey,
      });
      await tx.delete(vulnerabilityAliases).where(eq(vulnerabilityAliases.id, alias.id));
    }

    await tx
      .update(vulnerabilities)
      .set({ mergedIntoId: canonicalId, updatedAt: new Date() })
      .where(eq(vulnerabilities.id, otherId));
    await tx.delete(decisionPackets).where(eq(decisionPackets.vulnerabilityId, otherId));

    await insertVulnerabilityEvent(tx, {
      vulnerabilityId: canonicalId,
      kind: "merge",
      actor,
      note: note ?? null,
      metadata: { merged_vulnerability_id: otherId, title: other.title },
    });
    await insertVulnerabilityEvent(tx, {
      vulnerabilityId: otherId,
      kind: "merge",
      actor,
      note: note ?? null,
      metadata: { merged_into: canonicalId },
    });
    await tx.insert(feedbackEvents).values(
      buildFeedbackRow({
        vulnerabilityId: canonicalId,
        kind: "merge",
        actor,
        payload: { merged_vulnerability_id: otherId, note: note ?? null },
      }),
    );
    return { canonicalId, merged: true };
  });

  if (result.merged) {
    const { recomputeVulnerabilities } = await import("@/lib/decisions/packets");
    await recomputeVulnerabilities([result.canonicalId]);
  }
  return result;
}

export async function splitVulnerability(
  actor: Actor,
  requestedVulnerabilityId: string,
  findingIds: string[],
  note?: string,
): Promise<{ originalId: string; newId: string }> {
  const db = getDb();
  const result = await db.transaction(async (tx) => {
    const rootId = await rootAndResolve(tx, requestedVulnerabilityId);
    const rootRows = await tx.select().from(vulnerabilities).where(eq(vulnerabilities.id, rootId)).limit(1);
    const root = rootRows[0];
    if (!root) throw new ApiError(404, "vulnerability_not_found", "Vulnerability not found");

    const memberRows = await tx.select().from(findings).where(eq(findings.vulnerabilityId, rootId));
    const memberIds = new Set(memberRows.map((row) => row.id));
    const uniqueSelected = [...new Set(findingIds)];
    if (!uniqueSelected.length || uniqueSelected.some((id) => !memberIds.has(id))) {
      throw new ApiError(400, "finding_not_in_vulnerability", "All finding_ids must belong to the vulnerability");
    }
    if (uniqueSelected.length >= memberRows.length) {
      throw new ApiError(409, "cannot_split_all_findings", "At least one finding must remain in the original vulnerability");
    }

    const selectedRows = memberRows.filter((row) => uniqueSelected.includes(row.id));
    const primary = selectedRows[0]!;
    const newId = randomUUID();
    const identityHash = sha256Hex(`split\0${rootId}\0${[...uniqueSelected].sort().join(",")}`);
    await tx.insert(vulnerabilities).values({
      id: newId,
      targetId: root.targetId,
      campaignId: root.campaignId,
      identityHash,
      identityVersion: IDENTITY_VERSION,
      title: primary.title,
      summary: primary.description ? primary.description.slice(0, 2000) : null,
      primaryCwe: primary.cwe[0] ?? null,
      cwe: normalizeCweIds(primary.cwe),
      location: (primary.location ?? null) as JsonRecord | null,
      subjectKey: root.subjectKey,
      createdAt: new Date(),
      updatedAt: new Date(),
    });

    await tx
      .update(findings)
      .set({ vulnerabilityId: newId })
      .where(inArray(findings.id, uniqueSelected));

    for (const finding of selectedRows) {
      const aliasKey = normalizeText(finding.sourceFingerprint ?? finding.sourceId ?? finding.identityHash);
      await upsertAlias(tx, {
        vulnerabilityId: newId,
        targetId: root.targetId,
        campaignId: root.campaignId,
        tool: finding.tool,
        aliasKey,
      });
    }

    await insertVulnerabilityEvent(tx, {
      vulnerabilityId: rootId,
      kind: "split",
      actor,
      note: note ?? null,
      metadata: { new_vulnerability_id: newId, finding_ids: uniqueSelected },
    });
    await insertVulnerabilityEvent(tx, {
      vulnerabilityId: newId,
      kind: "split",
      actor,
      note: note ?? null,
      metadata: { split_from: rootId, finding_ids: uniqueSelected },
    });
    await tx.insert(feedbackEvents).values(
      buildFeedbackRow({
        vulnerabilityId: rootId,
        kind: "split",
        actor,
        payload: { new_vulnerability_id: newId, finding_ids: uniqueSelected, note: note ?? null },
      }),
    );
    return { originalId: rootId, newId };
  });

  const { recomputeVulnerabilities } = await import("@/lib/decisions/packets");
  await recomputeVulnerabilities([result.originalId, result.newId]);
  return result;
}

export async function findVulnerabilityForFinding(findingId: string) {
  const db = getDb();
  const rows = await db
    .select({ vulnerability: vulnerabilities })
    .from(findings)
    .innerJoin(vulnerabilities, eq(findings.vulnerabilityId, vulnerabilities.id))
    .where(eq(findings.id, findingId))
    .limit(1);
  return rows[0]?.vulnerability ?? null;
}
