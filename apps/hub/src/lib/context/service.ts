import { randomUUID } from "node:crypto";
import { eq } from "drizzle-orm";
import type {
  ContextConfidence,
  ContextMethod,
  DependencyScope,
  ExposureLevel,
  ReachabilityState,
  TargetEnvironment,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import { resolveRootVulnerabilityId } from "@/lib/decisions/service";
import { recomputeVulnerabilities } from "@/lib/decisions/packets";
import { ApiError } from "@/lib/http";
import {
  vulnerabilityContext,
  vulnerabilityEvents,
  vulnerabilities,
  type JsonRecord,
} from "@/db/schema";

export interface ContextInput {
  exposure?: ExposureLevel;
  environment?: TargetEnvironment;
  reachability?: ReachabilityState;
  dependency_scope?: DependencyScope;
  method?: ContextMethod;
  source?: string;
  confidence?: ContextConfidence;
  coverage?: JsonRecord;
  note?: string;
}

export async function getContextForVulnerability(vulnerabilityId: string) {
  const db = getDb();
  const id = await resolveRootVulnerabilityId(vulnerabilityId);
  const rows = await db
    .select()
    .from(vulnerabilityContext)
    .where(eq(vulnerabilityContext.vulnerabilityId, id))
    .limit(1);
  return rows[0] ?? null;
}

export async function putContext(actor: Actor, vulnerabilityId: string, input: ContextInput) {
  const db = getDb();
  const id = await resolveRootVulnerabilityId(vulnerabilityId);
  const vulnRows = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).limit(1);
  if (!vulnRows[0]) throw new ApiError(404, "vulnerability_not_found", "Vulnerability not found");
  const existingRows = await db
    .select()
    .from(vulnerabilityContext)
    .where(eq(vulnerabilityContext.vulnerabilityId, id))
    .limit(1);
  const existing = existingRows[0] ?? null;
  const now = new Date();
  const next = {
    vulnerabilityId: id,
    exposure: input.exposure ?? existing?.exposure ?? ("unknown" as const),
    environment: input.environment ?? existing?.environment ?? null,
    reachability: input.reachability ?? existing?.reachability ?? ("unknown" as const),
    dependencyScope: input.dependency_scope ?? existing?.dependencyScope ?? ("unknown" as const),
    method: input.method ?? "manual",
    source: input.source ?? "manual",
    confidence: input.confidence ?? "unknown",
    coverage: (input.coverage ?? existing?.coverage ?? null) as JsonRecord | null,
    note: input.note ?? existing?.note ?? null,
    updatedByType: actor.type,
    updatedById: actor.id ?? null,
    updatedByLabel: actor.label,
    updatedAt: now,
  };

  await db
    .insert(vulnerabilityContext)
    .values(next)
    .onConflictDoUpdate({ target: vulnerabilityContext.vulnerabilityId, set: next });

  await db.insert(vulnerabilityEvents).values({
    id: randomUUID(),
    vulnerabilityId: id,
    kind: "context",
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
    note: input.note ?? null,
    metadata: {
      before: existing
        ? {
            exposure: existing.exposure,
            environment: existing.environment,
            reachability: existing.reachability,
            dependency_scope: existing.dependencyScope,
          }
        : null,
      after: {
        exposure: next.exposure,
        environment: next.environment,
        reachability: next.reachability,
        dependency_scope: next.dependencyScope,
      },
    },
  });

  await recomputeVulnerabilities([id]);
  return next;
}

export async function importContextItems(
  actor: Actor,
  items: Array<{ vulnerability_id: string } & ContextInput>,
) {
  const results = [];
  for (const item of items) {
    const { vulnerability_id, ...input } = item;
    const context = await putContext(actor, vulnerability_id, input);
    results.push({ vulnerability_id, context });
  }
  return results;
}
