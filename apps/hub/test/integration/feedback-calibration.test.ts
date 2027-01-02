import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { eq } from "drizzle-orm";
import { IngestEnvelopeSchema, type IngestEnvelopeInput } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { feedbackEvents, findings, remediationPlans } from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { recordVerification, updateFinding } from "@/lib/findings/service";
import { recordFeedback, backfillFeedback } from "@/lib/feedback/service";
import { recomputeAllPackets } from "@/lib/decisions/packets";
import { getMetrics } from "@/lib/metrics/service";
import { expireRiskAcceptances } from "@/lib/decisions/sweep";
import { listQueue } from "@/lib/decisions/service";
import {
  addClusterVulnerabilities,
  createCluster,
  draftPlansForCluster,
  getCluster,
  suggestClusters,
} from "@/lib/remediation/clusters";
import { createPlan, updatePlan } from "@/lib/remediation/plans";
import { ApiError } from "@/lib/http";
import type { Actor } from "@/lib/auth/api";

const databaseUrl = process.env.DATABASE_URL!;
const actor: Actor = { type: "token", label: "feedback-test", scopes: ["read", "ingest", "write"] };

async function ensureDatabase(): Promise<void> {
  const url = new URL(databaseUrl);
  const databaseName = decodeURIComponent(url.pathname.replace(/^\//, ""));
  const adminUrl = new URL(databaseUrl);
  adminUrl.pathname = "/postgres";
  const admin = new pg.Client({ connectionString: adminUrl.toString() });
  await admin.connect();
  try {
    const exists = await admin.query("SELECT 1 FROM pg_database WHERE datname = $1", [databaseName]);
    if (!exists.rowCount) await admin.query(`CREATE DATABASE "${databaseName.replace(/"/g, '""')}"`);
  } finally {
    await admin.end();
  }
}

async function resetSchema(): Promise<void> {
  const client = new pg.Client({ connectionString: databaseUrl });
  await client.connect();
  try {
    await client.query("DROP EXTENSION IF EXISTS pg_trgm CASCADE");
  } catch {
    // ignore
  }
  try {
    await client.query("DROP SCHEMA IF EXISTS public CASCADE");
    await client.query("CREATE SCHEMA public");
    const migrationsDir = fileURLToPath(new URL("../../drizzle", import.meta.url));
    const files = (await readdir(migrationsDir)).filter((file) => file.endsWith(".sql")).sort();
    for (const file of files) {
      await client.query(await readFile(path.join(migrationsDir, file), "utf8"));
    }
  } finally {
    await client.end();
  }
}

function env(input: {
  tool?: string;
  target: string;
  externalId: string;
  findings: NonNullable<IngestEnvelopeInput["findings"]>;
  coverage?: NonNullable<IngestEnvelopeInput["run"]["coverage"]>;
}): IngestEnvelopeInput {
  return {
    tool: input.tool ?? "feedback-tool",
    target: { slug: input.target, create: true, name: input.target, kind: "repo", environment: "dev", criticality: "low" },
    campaign: "main",
    run: { external_id: input.externalId, status: "complete", coverage: input.coverage },
    findings: input.findings,
  };
}

async function ingest(input: Parameters<typeof env>[0]) {
  return ingestEnvelope(IngestEnvelopeSchema.parse(env(input)), actor);
}

async function expectApiError(promise: Promise<unknown>, status: number, code?: string) {
  try {
    await promise;
    throw new Error("Expected ApiError");
  } catch (error) {
    expect(error).toBeInstanceOf(ApiError);
    expect((error as ApiError).status).toBe(status);
    if (code) expect((error as ApiError).code).toBe(code);
  }
}

describe("feedback, trust, expiry, metrics, and clusters", () => {
  beforeAll(async () => {
    await ensureDatabase();
    await resetSchema();
  });

  afterAll(async () => {
    await getPool().end();
  });

  it("records feedback from triage and verification and uses detector trust to lower confidence", async () => {
    await ingest({
      tool: "trust-tool",
      target: "trust-target",
      externalId: "trust-1",
      findings: [
        {
          source_fingerprint: "trust-a",
          title: "Trust rule A",
          severity: "high",
          confidence: "high",
          rule_id: "rule-x",
          location: { kind: "source", file: "src/trust-a.ts" },
        },
      ],
    });
    const db = getDb();
    const findingA = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "trust-a")!;
    await updateFinding(findingA.id, actor, {
      status: "false_positive",
      note: "confirmed false positive",
    });
    const feedback = await db
      .select()
      .from(feedbackEvents)
      .where(eq(feedbackEvents.findingId, findingA.id));
    const fp = feedback.find((row) => row.kind === "false_positive");
    expect(fp).toBeTruthy();
    expect(fp?.payload).toMatchObject({ tool: "trust-tool", rule_key: "rule-x" });

    await ingest({
      tool: "trust-tool",
      target: "trust-target-2",
      externalId: "trust-2",
      findings: [
        {
          source_fingerprint: "trust-b",
          title: "Trust rule B",
          severity: "high",
          confidence: "high",
          rule_id: "rule-x",
          location: { kind: "source", file: "src/trust-b.ts" },
        },
      ],
    });
    const findingB = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "trust-b")!;
    const before = await listQueue({ campaign: "main", target: "trust-target-2", includeAccept: false, page: 1, pageSize: 20 });
    expect(before.items[0]?.packet.lane).toBe("plan");
    expect(before.items[0]?.packet.factors.detector_trust.bucket).toBe("unknown");

    for (let i = 0; i < 4; i += 1) {
      await recordFeedback({
        vulnerabilityId: findingA.vulnerabilityId,
        findingId: findingA.id,
        kind: "false_positive",
        actor,
        payload: { tool: "trust-tool", rule_key: "rule-x" },
      });
    }
    await recomputeAllPackets();
    const after = await listQueue({ campaign: "main", target: "trust-target-2", includeAccept: false, page: 1, pageSize: 20 });
    expect(after.items[0]?.packet.factors.detector_trust.bucket).toBe("poor");
    expect(after.items[0]?.packet.lane).toBe("validate");
    expect(after.items[0]?.packet.confidence).toBe("low");

    const detail = await db.select().from(findings).where(eq(findings.id, findingB.id)).limit(1);
    expect(detail[0]?.vulnerabilityId).toBe(findingB.vulnerabilityId);
  });

  it("requires acceptance details and reopens expired risk acceptance with feedback", async () => {
    await ingest({
      tool: "expiry-tool",
      target: "expiry-target",
      externalId: "expiry-1",
      findings: [
        {
          source_fingerprint: "expiry-finding",
          title: "Risk accepted issue",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/expiry.ts" },
        },
      ],
    });
    const db = getDb();
    const finding = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "expiry-finding")!;
    await expectApiError(
      updateFinding(finding.id, actor, { status: "risk_accepted", note: "no details" }),
      400,
      "acceptance_details_required",
    );
    await updateFinding(finding.id, actor, {
      status: "risk_accepted",
      riskAcceptedUntil: "2999-01-01T00:00:00Z",
      riskAcceptedReason: "accepted temporarily",
    });
    let queue = await listQueue({ campaign: "main", target: "expiry-target", includeAccept: true, page: 1, pageSize: 20 });
    expect(queue.items[0]?.packet.lane).toBe("accept");
    expect(queue.items[0]?.packet.lifecycle).toBe("accepted");

    // Move expiry into the past to exercise the sweep.
    await db
      .update(findings)
      .set({ riskAcceptedUntil: new Date("2000-01-01T00:00:00Z") })
      .where(eq(findings.id, finding.id));
    const swept = await expireRiskAcceptances(actor);
    expect(swept.expired).toBeGreaterThan(0);
    const after = (await db.select().from(findings).where(eq(findings.id, finding.id)).limit(1))[0]!;
    expect(after.status).toBe("confirmed");
    expect(after.riskAcceptedUntil).toBeNull();
    const expiredFeedback = await db
      .select()
      .from(feedbackEvents)
      .where(eq(feedbackEvents.findingId, finding.id));
    expect(expiredFeedback.some((row) => row.kind === "acceptance_expired")).toBe(true);
    queue = await listQueue({ campaign: "main", target: "expiry-target", includeAccept: true, page: 1, pageSize: 20 });
    expect(queue.items[0]?.packet.lane).not.toBe("accept");

    const backfillFirst = await backfillFeedback();
    const backfillSecond = await backfillFeedback();
    expect(backfillFirst.inserted + backfillFirst.skipped).toBeGreaterThan(0);
    expect(backfillSecond.inserted).toBe(0);
  });

  it("computes metrics with definitions and records effort", async () => {
    await ingest({
      tool: "metrics-tool",
      target: "metrics-target",
      externalId: "metrics-1",
      findings: [
        {
          source_fingerprint: "metrics-finding",
          title: "Fixable high issue",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/metrics.ts" },
          fix: { available: true, versions: ["2.0.0"], package: "metrics-pkg" },
        },
      ],
    });
    const clean = await ingest({
      tool: "metrics-tool",
      target: "metrics-target",
      externalId: "metrics-2",
      findings: [],
      coverage: { subjects: [{ kind: "file", key: "src/metrics.ts", match: "exact" }] },
    });
    const db = getDb();
    const finding = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "metrics-finding")!;
    await recordVerification(finding.id, actor, {
      result: "verified",
      method: "rerun",
      runId: clean.runId,
      note: "clean covered rerun",
    });
    const plan = await createPlan(actor, finding.vulnerabilityId, {});
    await updatePlan(actor, plan.id, { status: "completed", actual_effort_minutes: 60 });

    const metrics = await getMetrics({ target: "metrics-target", campaign: "main" });
    expect(metrics.findings_total).toBe(1);
    expect(metrics.vulnerabilities_total).toBe(1);
    expect(metrics.verified_fix_rate).toBe(1);
    expect(metrics.false_closure_rate).toBe(0);
    expect(metrics.effort_hours_recorded).toBe(1);
    expect(metrics.risk_weighted_resolved).toBe(5);
    expect(metrics.weighted_risk_per_effort_hour).toBe(5);
    expect(metrics.effort_coverage_percent).toBe(1);
    expect(metrics.caveats.length).toBeGreaterThan(0);

    // A later regression creates false closure evidence.
    await ingest({
      tool: "metrics-tool",
      target: "metrics-target",
      externalId: "metrics-3",
      findings: [
        {
          source_fingerprint: "metrics-finding",
          title: "Fixable high issue",
          description: "returned",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/metrics.ts" },
          status_hint: "open",
        },
      ],
    });
    const afterRegression = await getMetrics({ target: "metrics-target", campaign: "main" });
    expect(afterRegression.false_closure_rate).toBe(1);
  });

  it("creates clusters, suggests shared weaknesses, and batch-drafts plans", async () => {
    await ingest({
      tool: "cluster-tool",
      target: "cluster-target",
      externalId: "cluster-1",
      findings: [
        {
          source_fingerprint: "cluster-a",
          title: "SQL injection A",
          severity: "high",
          confidence: "high",
          cwe: ["CWE-89"],
          location: { kind: "source", file: "src/a.ts" },
        },
        {
          source_fingerprint: "cluster-b",
          title: "SQL injection B",
          severity: "medium",
          confidence: "high",
          cwe: ["CWE-89"],
          location: { kind: "source", file: "src/b.ts" },
        },
      ],
    });
    const db = getDb();
    const rows = (await db.select().from(findings)).filter((row) => row.sourceFingerprint?.startsWith("cluster-"));
    const ids = rows.map((row) => row.vulnerabilityId);
    expect(new Set(ids).size).toBe(2);

    const suggestions = await suggestClusters({ target: "cluster-target", campaign: "main" });
    expect(suggestions.some((entry) => entry.vulnerability_ids.length === 2)).toBe(true);

    const cluster = await createCluster(actor, {
      target: "cluster-target",
      campaign: "main",
      title: "SQL injection root cause",
      weakness_cwe: "CWE-89",
      owner: "platform",
    });
    await addClusterVulnerabilities(actor, cluster.id, ids);
    const detail = await getCluster(cluster.id);
    expect(detail.vulnerabilities).toHaveLength(2);

    const drafted = await draftPlansForCluster(actor, cluster.id);
    expect(drafted.created).toHaveLength(2);
    const second = await draftPlansForCluster(actor, cluster.id);
    expect(second.created).toHaveLength(0);
    expect(second.skipped).toHaveLength(2);
    const plans = await db.select().from(remediationPlans);
    expect(plans.length).toBeGreaterThanOrEqual(2);
  });
});
