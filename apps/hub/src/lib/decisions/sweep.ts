import { randomUUID } from "node:crypto";
import { and, eq, isNotNull, lt } from "drizzle-orm";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import { buildFeedbackRow } from "@/lib/feedback/service";
import { feedbackEvents, findingEvents, findings } from "@/db/schema";
import { recomputeVulnerabilities } from "./packets";

export async function expireRiskAcceptances(actor?: Actor): Promise<{ expired: number; vulnerabilityIds: string[] }> {
  const db = getDb();
  const now = new Date();
  const rows = await db
    .select()
    .from(findings)
    .where(and(eq(findings.status, "risk_accepted"), isNotNull(findings.riskAcceptedUntil), lt(findings.riskAcceptedUntil, now)));
  const touched = new Set<string>();
  const systemActor: Actor = actor ?? { type: "system", label: "acceptance-sweep", scopes: ["write"] };
  for (const finding of rows) {
    await db
      .update(findings)
      .set({
        status: "confirmed",
        statusSource: "hub",
        riskAcceptedUntil: null,
        riskAcceptedReason: null,
        riskAcceptedBy: null,
        updatedAt: now,
      })
      .where(eq(findings.id, finding.id));
    await db.insert(findingEvents).values({
      id: randomUUID(),
      findingId: finding.id,
      kind: "status_changed",
      actorType: systemActor.type,
      actorId: systemActor.id ?? null,
      actorLabel: systemActor.label,
      fromStatus: "risk_accepted",
      toStatus: "confirmed",
      note: `Risk acceptance expired${finding.riskAcceptedReason ? `: ${finding.riskAcceptedReason}` : ""}`,
      metadata: { source: "acceptance_expiry", expired_at: finding.riskAcceptedUntil?.toISOString() ?? null },
    });
    await db.insert(feedbackEvents).values(
      buildFeedbackRow({
        vulnerabilityId: finding.vulnerabilityId,
        findingId: finding.id,
        kind: "acceptance_expired",
        actor: systemActor,
        payload: {
          until: finding.riskAcceptedUntil?.toISOString() ?? null,
          reason: finding.riskAcceptedReason,
          tool: finding.tool,
          rule_key: finding.ruleId ?? finding.category ?? "unknown",
        },
      }),
    );
    touched.add(finding.vulnerabilityId);
  }
  if (touched.size) await recomputeVulnerabilities([...touched]);
  return { expired: rows.length, vulnerabilityIds: [...touched] };
}
