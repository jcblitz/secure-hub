import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { eq } from "drizzle-orm";
import {
  DEFAULT_DECISION_POLICY,
  IngestEnvelopeSchema,
  type IngestEnvelopeInput,
} from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { decisionPackets, findings, vulnerabilities } from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { updateTarget } from "@/lib/catalog/service";
import { savePolicy } from "@/lib/decisions/policy";
import { recomputeAllPackets } from "@/lib/decisions/packets";
import { getVulnerabilityDetail, listQueue } from "@/lib/decisions/service";
import { syncEpss, syncKev } from "@/lib/intel/service";
import type { Actor } from "@/lib/auth/api";

const databaseUrl = process.env.DATABASE_URL!;
const actor: Actor = {
  type: "system",
  label: "decision-integration-test",
  scopes: ["read", "ingest", "write"],
};

const fixturePath = (name: string) =>
  fileURLToPath(new URL(`../../../../fixtures/intel/${name}`, import.meta.url));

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

function envelope(input: {
  tool: string;
  target: { slug: string; criticality?: "low" | "medium" | "high" | "critical"; owner?: string; environment?: "prod" | "dev" };
  externalId: string;
  findings: NonNullable<IngestEnvelopeInput["findings"]>;
}): IngestEnvelopeInput {
  return {
    tool: input.tool,
    target: {
      slug: input.target.slug,
      create: true,
      name: input.target.slug,
      kind: "repo",
      criticality: input.target.criticality,
      owner: input.target.owner,
      environment: input.target.environment,
    },
    campaign: "main",
    run: { external_id: input.externalId, status: "complete", source_ref: "git:abc" },
    findings: input.findings,
  };
}

async function ingest(input: Parameters<typeof envelope>[0]) {
  return ingestEnvelope(IngestEnvelopeSchema.parse(envelope(input)), actor);
}

describe("decision-first ingestion", () => {
  beforeAll(async () => {
    await ensureDatabase();
    await resetSchema();
  });

  afterAll(async () => {
    await getPool().end();
  });

  it("creates vulnerabilities and decision packets, and ranks KEV+critical above unexposed work after intel sync", async () => {
    const kev = await syncKev({ file: fixturePath("kev-sample.json") });
    const epss = await syncEpss({ file: fixturePath("epss-sample.csv") });
    expect(kev.records).toBeGreaterThan(0);
    expect(epss.records).toBeGreaterThan(0);

    await ingest({
      tool: "test-tool",
      target: { slug: "alpha", criticality: "high", owner: "platform", environment: "prod" },
      externalId: "alpha-1",
      findings: [
        {
          source_fingerprint: "alpha-kev",
          title: "KEV vulnerability in dependency",
          description: "A dependency vulnerability",
          advisory_ids: ["CVE-2024-9143"],
          rule_id: "CVE-2024-9143",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "package-lock.json" },
          fix: { available: true, versions: ["1.0.1"], package: "openssl" },
          evidence: { pkg_name: "openssl", installed_version: "1.0.0", fixed_version: "1.0.1" },
        },
      ],
    });
    await ingest({
      tool: "test-tool",
      target: { slug: "beta", criticality: "low", owner: "team-b", environment: "dev" },
      externalId: "beta-1",
      findings: [
        {
          source_fingerprint: "beta-unexposed",
          title: "Unexposed high issue",
          description: "High severity but internal and not reachable",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/other.ts" },
        },
      ],
    });

    const db = getDb();
    const vulnRows = await db.select().from(vulnerabilities);
    expect(vulnRows).toHaveLength(2);
    const findingRows = await db.select().from(findings);
    expect(findingRows.every((row) => Boolean(row.vulnerabilityId))).toBe(true);
    const alphaFinding = findingRows.find((row) => row.sourceFingerprint === "alpha-kev")!;
    expect(alphaFinding.advisoryIds).toContain("CVE-2024-9143");
    expect(alphaFinding.fix).toMatchObject({ available: true, versions: ["1.0.1"], package: "openssl" });

    const queue = await listQueue({
      campaign: "main",
      includeAccept: false,
      page: 1,
      pageSize: 50,
    });
    const alpha = queue.items.find((item) => item.target.slug === "alpha")!;
    const beta = queue.items.find((item) => item.target.slug === "beta")!;
    expect(alpha.packet.lane).toBe("act_now");
    expect(alpha.packet.matched_rule).toBe("act-kev-exposed");
    expect(alpha.packet.factors["exploitability.kev"]).toMatchObject({ bucket: "yes", as_of: "2027-01-01" });
    expect(alpha.packet.factors["exploitability.epss"]).toMatchObject({ bucket: "high" });
    expect(alpha.packet.owner).toBe("platform");
    expect(alpha.packet.recommended_action.type).toBe("upgrade_dependency");
    expect(beta.packet.lane).toBe("plan");
    expect(queue.items.indexOf(alpha)).toBeLessThan(queue.items.indexOf(beta));

    const detail = await getVulnerabilityDetail(alpha.id);
    expect(detail?.packet?.vulnerability_id).toBe(alpha.id);
    expect(detail?.members).toHaveLength(1);
    expect(detail?.packet?.explanation.join(" ")).toContain("matched rule act-kev-exposed");
  });

  it("keeps unknown severity unscored and routes it to validate", async () => {
    await ingest({
      tool: "test-tool",
      target: { slug: "gamma", criticality: "high", environment: "prod" },
      externalId: "gamma-1",
      findings: [
        {
          source_fingerprint: "gamma-unknown",
          title: "Severity missing",
          description: "No severity in source",
          location: { kind: "source", file: "src/gamma.ts" },
        },
      ],
    });
    const queue = await listQueue({
      campaign: "main",
      target: "gamma",
      includeAccept: false,
      page: 1,
      pageSize: 50,
    });
    expect(queue.items).toHaveLength(1);
    expect(queue.items[0]?.severity).toBe("unscored");
    expect(queue.items[0]?.packet.lane).toBe("validate");
  });

  it("recomputes packets when target context or policy changes and bumps policy version", async () => {
    const db = getDb();
    const findingRows = await db.select().from(findings);
    const betaFinding = findingRows.find((row) => row.sourceFingerprint === "beta-unexposed")!;
    expect(betaFinding.vulnerabilityId).toBeTruthy();
    const before = await db
      .select()
      .from(decisionPackets)
      .where(eq(decisionPackets.vulnerabilityId, betaFinding.vulnerabilityId));
    expect(before[0]?.lane).toBe("plan");

    await updateTarget("beta", { criticality: "critical" });
    const afterTarget = await db
      .select()
      .from(decisionPackets)
      .where(eq(decisionPackets.vulnerabilityId, betaFinding.vulnerabilityId));
    expect(afterTarget[0]?.lane).toBe("fix_now");

    const monitorPolicy = {
      ...DEFAULT_DECISION_POLICY,
      rules: [{ id: "monitor-all", lane: "monitor" as const, when: { always: true as const } }],
    };
    const saved = await savePolicy(monitorPolicy);
    expect(saved.version).toBe(2);
    await recomputeAllPackets();
    const afterPolicy = await db
      .select()
      .from(decisionPackets)
      .where(eq(decisionPackets.vulnerabilityId, betaFinding.vulnerabilityId));
    expect(afterPolicy[0]?.lane).toBe("monitor");
    expect(afterPolicy[0]?.policyVersion).toBe(2);

    const restored = await savePolicy(DEFAULT_DECISION_POLICY);
    expect(restored.version).toBe(3);
    await recomputeAllPackets();
    const restoredPacket = await db
      .select()
      .from(decisionPackets)
      .where(eq(decisionPackets.vulnerabilityId, betaFinding.vulnerabilityId));
    expect(restoredPacket[0]?.lane).toBe("fix_now");
    expect(restoredPacket[0]?.policyVersion).toBe(3);
  });
});
