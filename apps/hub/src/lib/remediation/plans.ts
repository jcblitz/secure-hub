import { randomUUID } from "node:crypto";
import { asc, eq } from "drizzle-orm";
import {
  aggregateTimeSensitivity,
  deriveFixMetadata,
  type BreakingRisk,
  type EffortEstimate,
  type RemediationAction,
  type RemediationStatus,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import type { Actor } from "@/lib/auth/api";
import { resolveRootVulnerabilityId } from "@/lib/decisions/service";
import { recordFeedback } from "@/lib/feedback/service";
import { ApiError } from "@/lib/http";
import {
  findings,
  remediationPlans,
  vulnerabilityEvents,
  vulnerabilities,
  type JsonRecord,
} from "@/db/schema";

export interface PlanCreateInput {
  action_type?: RemediationAction;
  summary?: string;
  action?: JsonRecord;
  validation?: JsonRecord;
  rollback?: JsonRecord;
  estimated_effort?: EffortEstimate;
  breaking_risk?: BreakingRisk;
  owner?: string;
}

export async function listPlans(vulnerabilityId: string) {
  const db = getDb();
  const id = await resolveRootVulnerabilityId(vulnerabilityId);
  return db
    .select()
    .from(remediationPlans)
    .where(eq(remediationPlans.vulnerabilityId, id))
    .orderBy(asc(remediationPlans.createdAt));
}

export async function getPlan(id: string) {
  const db = getDb();
  const rows = await db.select().from(remediationPlans).where(eq(remediationPlans.id, id)).limit(1);
  return rows[0] ?? null;
}

function draftFromMembers(
  vulnerability: typeof vulnerabilities.$inferSelect,
  members: Array<typeof findings.$inferSelect>,
  input: PlanCreateInput,
) {
  const fix = deriveFixMetadata(
    members.map((member) => ({
      severity: member.severity,
      evidence: (member.evidence ?? null) as Record<string, unknown> | null,
      remediation: (member.remediation ?? null) as Record<string, unknown> | null,
      fix: (member.fix ?? null) as Record<string, unknown> | null,
      cwe: member.cwe,
      title: member.title,
      category: member.category,
      sourceMetadata: (member.sourceMetadata ?? null) as Record<string, unknown> | null,
    })),
  );
  const timeSensitivity = aggregateTimeSensitivity(
    members.map((member) => ({
      severity: member.severity,
      category: member.category,
      title: member.title,
      cwe: member.cwe,
      evidence: (member.evidence ?? null) as Record<string, unknown> | null,
      sourceMetadata: (member.sourceMetadata ?? null) as Record<string, unknown> | null,
    })),
  );
  const strategy = members
    .map((member) => {
      const remediation = (member.remediation ?? {}) as Record<string, unknown>;
      return typeof remediation.strategy === "string" ? remediation.strategy.trim() : null;
    })
    .find(Boolean);

  if (fix.package && fix.versions.length) {
    return {
      actionType: "upgrade_dependency" as RemediationAction,
      summary:
        input.summary ??
        `Upgrade ${fix.package}${fix.installedVersions[0] ? ` from ${fix.installedVersions[0]}` : ""} to ${fix.versions.join(" or ")}`,
      action: input.action ?? {
        package: fix.package,
        ecosystem: fix.ecosystem,
        purl: fix.purl,
        from_versions: fix.installedVersions,
        to_versions: fix.versions,
      },
      validation: input.validation ?? {
        instructions: "Run the target test suite and re-run the originating scanner with coverage of the affected package",
      },
      rollback: input.rollback ?? {
        instructions: "Revert the dependency version bump and lockfile changes",
      },
    };
  }
  if (timeSensitivity === "secret") {
    return {
      actionType: "rotate_secret" as RemediationAction,
      summary: input.summary ?? `Rotate the exposed credential for ${vulnerability.title} and remove it from source`,
      action: input.action ?? {
        instructions: strategy ?? "Rotate the credential, purge it from source control history, and redeploy",
        secret_handling: "Never store the secret value in a plan or note",
      },
      validation: input.validation ?? {
        instructions: "Re-run the secret scanner and confirm the finding is absent from a covered run",
      },
      rollback: input.rollback ?? { instructions: "Redeploy the previous configuration if rotation fails; do not restore the leaked credential" },
    };
  }
  if (strategy || members.some((member) => Array.isArray((member.remediation as Record<string, unknown> | null)?.code_changes))) {
    const codeChanges = members
      .map((member) => (member.remediation as Record<string, unknown> | null)?.code_changes)
      .find((value) => Array.isArray(value) && value.length > 0);
    return {
      actionType: "patch_code" as RemediationAction,
      summary: input.summary ?? (strategy ? strategy.slice(0, 500) : `Apply the recorded remediation for ${vulnerability.title}`),
      action: input.action ?? {
        instructions: strategy ?? "Apply the recorded code change",
        code_changes: codeChanges ?? undefined,
      },
      validation: input.validation ?? {
        instructions: "Add or run a regression test and re-run the originating scanner with coverage of the subject",
      },
      rollback: input.rollback ?? { instructions: "Revert the patch/commit" },
    };
  }
  return {
    actionType: "investigate" as RemediationAction,
    summary: input.summary ?? `Investigate and remediate ${vulnerability.title}`,
    action: input.action ?? { instructions: "Determine root cause and remediation; record evidence on the finding" },
    validation: input.validation ?? { instructions: "Re-run the detector with coverage of the subject and record verification" },
    rollback: input.rollback ?? { instructions: "Revert the change if validation fails" },
  };
}

export async function createPlan(actor: Actor, vulnerabilityId: string, input: PlanCreateInput = {}) {
  const db = getDb();
  const id = await resolveRootVulnerabilityId(vulnerabilityId);
  const vulnRows = await db.select().from(vulnerabilities).where(eq(vulnerabilities.id, id)).limit(1);
  const vulnerability = vulnRows[0];
  if (!vulnerability) throw new ApiError(404, "vulnerability_not_found", "Vulnerability not found");
  const members = await db.select().from(findings).where(eq(findings.vulnerabilityId, id));
  const draft = draftFromMembers(vulnerability, members, input);
  const now = new Date();
  const planId = randomUUID();
  const primary = members[0] ?? null;
  const inserted = await db
    .insert(remediationPlans)
    .values({
      id: planId,
      vulnerabilityId: id,
      findingId: primary?.id ?? null,
      targetId: vulnerability.targetId,
      actionType: input.action_type ?? draft.actionType,
      status: "proposed",
      summary: input.summary ?? draft.summary,
      action: (input.action ?? draft.action) as JsonRecord,
      validation: (input.validation ?? draft.validation) as JsonRecord,
      rollback: (input.rollback ?? draft.rollback) as JsonRecord,
      estimatedEffort: input.estimated_effort ?? "unknown",
      breakingRisk: input.breaking_risk ?? "unknown",
      owner: input.owner ?? null,
      createdByType: actor.type,
      createdById: actor.id ?? null,
      createdByLabel: actor.label,
      createdAt: now,
      updatedAt: now,
    })
    .returning();
  await db.insert(vulnerabilityEvents).values({
    id: randomUUID(),
    vulnerabilityId: id,
    kind: "plan",
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
    metadata: { plan_id: planId, action: "created", action_type: input.action_type ?? draft.actionType },
  });
  return inserted[0]!;
}

export interface PlanUpdateInput {
  status?: RemediationStatus;
  summary?: string;
  action?: JsonRecord;
  validation?: JsonRecord;
  rollback?: JsonRecord;
  estimated_effort?: EffortEstimate;
  breaking_risk?: BreakingRisk;
  owner?: string | null;
  actual_effort_minutes?: number;
  note?: string;
}

export async function updatePlan(actor: Actor, planId: string, input: PlanUpdateInput) {
  const db = getDb();
  const plan = await getPlan(planId);
  if (!plan) throw new ApiError(404, "plan_not_found", "Remediation plan not found");
  const now = new Date();
  const updates: Partial<typeof remediationPlans.$inferInsert> = { updatedAt: now };
  if (input.status !== undefined) updates.status = input.status;
  if (input.summary !== undefined) updates.summary = input.summary;
  if (input.action !== undefined) updates.action = input.action;
  if (input.validation !== undefined) updates.validation = input.validation;
  if (input.rollback !== undefined) updates.rollback = input.rollback;
  if (input.estimated_effort !== undefined) updates.estimatedEffort = input.estimated_effort;
  if (input.breaking_risk !== undefined) updates.breakingRisk = input.breaking_risk;
  if (input.owner !== undefined) updates.owner = input.owner;
  if (input.actual_effort_minutes !== undefined) updates.actualEffortMinutes = input.actual_effort_minutes;
  await db.update(remediationPlans).set(updates).where(eq(remediationPlans.id, planId));
  await db.insert(vulnerabilityEvents).values({
    id: randomUUID(),
    vulnerabilityId: plan.vulnerabilityId,
    kind: "plan",
    actorType: actor.type,
    actorId: actor.id ?? null,
    actorLabel: actor.label,
    note: input.note ?? null,
    metadata: { plan_id: planId, before_status: plan.status, status: input.status ?? plan.status },
  });
  await recordFeedback({
    vulnerabilityId: plan.vulnerabilityId,
    kind: "plan_status",
    actor,
    payload: {
      plan_id: planId,
      from: plan.status,
      to: input.status ?? plan.status,
      action_type: plan.actionType,
      actual_effort_minutes: input.actual_effort_minutes ?? plan.actualEffortMinutes,
    },
  });
  return (await getPlan(planId))!;
}
