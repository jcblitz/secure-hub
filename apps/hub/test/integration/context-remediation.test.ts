import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { eq } from "drizzle-orm";
import { IngestEnvelopeSchema, type IngestEnvelopeInput } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { findings, vulnerabilityEvents } from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { putContext } from "@/lib/context/service";
import { createPlan, updatePlan } from "@/lib/remediation/plans";
import { getVulnerabilityDetail, listQueue } from "@/lib/decisions/service";
import { getFinding } from "@/lib/findings/service";
import { buildAgentPrompt } from "@/lib/findings/prompt";
import type { Actor } from "@/lib/auth/api";

const databaseUrl = process.env.DATABASE_URL!;
const actor: Actor = { type: "token", label: "context-test", scopes: ["read", "ingest", "write"] };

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
    // extension may not exist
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
  target: string;
  externalId: string;
  findings: NonNullable<IngestEnvelopeInput["findings"]>;
}): IngestEnvelopeInput {
  return {
    tool: "context-tool",
    target: { slug: input.target, create: true, name: input.target, kind: "repo", criticality: "low", environment: "dev" },
    campaign: "main",
    run: { external_id: input.externalId, status: "complete" },
    findings: input.findings,
  };
}

async function ingest(input: Parameters<typeof env>[0]) {
  return ingestEnvelope(IngestEnvelopeSchema.parse(env(input)), actor);
}

describe("context and remediation", () => {
  beforeAll(async () => {
    await ensureDatabase();
    await resetSchema();
  });

  afterAll(async () => {
    await getPool().end();
  });

  it("changes ranking from imported context and records context audit", async () => {
    await ingest({
      target: "ctx-target",
      externalId: "ctx-1",
      findings: [
        {
          source_fingerprint: "ctx-high",
          title: "High unreachable issue",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/a.ts" },
        },
        {
          source_fingerprint: "ctx-medium",
          title: "Medium reachable issue",
          severity: "medium",
          confidence: "high",
          location: { kind: "source", file: "src/b.ts" },
        },
      ],
    });
    const db = getDb();
    const rows = await db.select().from(findings);
    const high = rows.find((row) => row.sourceFingerprint === "ctx-high")!;
    const medium = rows.find((row) => row.sourceFingerprint === "ctx-medium")!;

    const initial = await listQueue({ campaign: "main", target: "ctx-target", includeAccept: false, page: 1, pageSize: 20 });
    const highItem = initial.items.find((item) => item.id === high.vulnerabilityId)!;
    const mediumItem = initial.items.find((item) => item.id === medium.vulnerabilityId)!;
    expect(highItem.packet.lane).toBe("plan");
    expect(mediumItem.packet.lane).toBe("monitor");

    await putContext(actor, medium.vulnerabilityId, {
      exposure: "authenticated",
      reachability: "reachable",
      method: "import",
      source: "appsec review",
      confidence: "medium",
      note: "reachable from tenant API",
    });

    const afterMedium = await listQueue({ campaign: "main", target: "ctx-target", includeAccept: false, page: 1, pageSize: 20 });
    const med = afterMedium.items.find((item) => item.id === medium.vulnerabilityId)!;
    const highAfter = afterMedium.items.find((item) => item.id === high.vulnerabilityId)!;
    expect(med.packet.lane).toBe("plan");
    expect(med.packet.factors.exposure).toMatchObject({ bucket: "authenticated", source: "context.appsec review" });
    expect(med.packet.factors.reachability.bucket).toBe("reachable");
    expect(afterMedium.items.indexOf(med)).toBeLessThan(afterMedium.items.indexOf(highAfter));

    await putContext(actor, high.vulnerabilityId, { exposure: "internet", method: "manual", source: "operator" });
    const afterHigh = await listQueue({ campaign: "main", target: "ctx-target", includeAccept: false, page: 1, pageSize: 20 });
    const highExposed = afterHigh.items.find((item) => item.id === high.vulnerabilityId)!;
    expect(highExposed.packet.lane).toBe("fix_now");
    expect(highExposed.packet.factors.exposure).toMatchObject({ bucket: "internet", source: "context.operator" });

    const events = await db
      .select()
      .from(vulnerabilityEvents)
      .where(eq(vulnerabilityEvents.vulnerabilityId, medium.vulnerabilityId));
    expect(events.some((event) => event.kind === "context")).toBe(true);

    const detail = await getVulnerabilityDetail(high.vulnerabilityId);
    expect(detail?.context).toMatchObject({ exposure: "internet", source: "operator" });
  });

  it("drafts and updates remediation plans, protects secrets, and includes plans in prompts", async () => {
    await ingest({
      target: "plan-target",
      externalId: "plan-1",
      findings: [
        {
          source_fingerprint: "plan-dep",
          title: "Vulnerable dependency path-to-regexp",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "package-lock.json" },
          fix: { available: true, versions: ["0.1.12"], package: "path-to-regexp", ecosystem: "npm" },
          evidence: { pkg_name: "path-to-regexp", installed_version: "0.1.10", fixed_version: "0.1.12" },
        },
        {
          source_fingerprint: "plan-secret",
          title: "Exposed API token",
          category: "API",
          severity: "critical",
          confidence: "high",
          location: { kind: "source", file: "src/config.ts" },
          evidence: { class: "secret", category: "API" },
          remediation: { strategy: "Rotate the exposed credential and remove it from source." },
        },
      ],
    });
    const db = getDb();
    const rows = await db.select().from(findings);
    const dep = rows.find((row) => row.sourceFingerprint === "plan-dep")!;
    const secret = rows.find((row) => row.sourceFingerprint === "plan-secret")!;

    const depPlan = await createPlan(actor, dep.vulnerabilityId, {});
    expect(depPlan.actionType).toBe("upgrade_dependency");
    expect(depPlan.action).toMatchObject({ package: "path-to-regexp", to_versions: ["0.1.12"], from_versions: ["0.1.10"] });
    expect(depPlan.validation).toBeTruthy();
    expect(depPlan.rollback).toBeTruthy();

    const updated = await updatePlan(actor, depPlan.id, {
      status: "completed",
      actual_effort_minutes: 30,
      note: "upgraded and tested",
    });
    expect(updated.status).toBe("completed");
    expect(updated.actualEffortMinutes).toBe(30);

    const secretPlan = await createPlan(actor, secret.vulnerabilityId, {});
    expect(secretPlan.actionType).toBe("rotate_secret");
    expect(JSON.stringify(secretPlan)).not.toContain("SUPER_SECRET");

    const detail = await getVulnerabilityDetail(dep.vulnerabilityId);
    expect(detail?.remediation_plans.length).toBe(1);
    expect(detail?.remediation_plans[0]).toMatchObject({ action_type: "upgrade_dependency", status: "completed" });

    const findingDetail = await getFinding(dep.id);
    expect(findingDetail.remediation_plans.length).toBe(1);
    const prompt = buildAgentPrompt(findingDetail, "remediate");
    expect(prompt).toContain("## Remediation plans");
    expect(prompt).toContain("path-to-regexp");
    const verifyPrompt = buildAgentPrompt(findingDetail, "verify");
    expect(verifyPrompt).toContain("--run-id");
    expect(verifyPrompt).toContain("coverage");

    const planEvents = await db
      .select()
      .from(vulnerabilityEvents)
      .where(eq(vulnerabilityEvents.vulnerabilityId, dep.vulnerabilityId));
    expect(planEvents.some((event) => event.kind === "plan")).toBe(true);
  });
});
