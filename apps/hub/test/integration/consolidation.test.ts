import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { eq, or } from "drizzle-orm";
import { IngestEnvelopeSchema, type IngestEnvelopeInput } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import {
  findingLinks,
  findingVerifications,
  findings,
  runCoverage,
  vulnerabilityEvents,
  vulnerabilities,
} from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { decideLink, recordVerification } from "@/lib/findings/service";
import { listQueue, getVulnerabilityDetail } from "@/lib/decisions/service";
import { splitVulnerability } from "@/lib/vulnerabilities/service";
import { getRun } from "@/lib/catalog/service";
import { ApiError } from "@/lib/http";
import type { Actor } from "@/lib/auth/api";

const databaseUrl = process.env.DATABASE_URL!;
const actor: Actor = {
  type: "token",
  label: "consolidation-test",
  scopes: ["read", "ingest", "write"],
};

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

function env(input: {
  tool: string;
  target: string;
  externalId: string;
  findings: NonNullable<IngestEnvelopeInput["findings"]>;
  coverage?: NonNullable<IngestEnvelopeInput["run"]["coverage"]>;
  scope?: string[];
  status?: "complete" | "partial";
}): IngestEnvelopeInput {
  return {
    tool: input.tool,
    target: { slug: input.target, create: true, name: input.target, kind: "repo" },
    campaign: "main",
    run: {
      external_id: input.externalId,
      status: input.status ?? "complete",
      source_ref: "git:test",
      coverage: input.coverage,
      scope: input.scope,
    },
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

function similarFinding(fingerprint: string) {
  return {
    source_fingerprint: fingerprint,
    title: "SQL injection in search",
    description: "q concatenated into SQL",
    category: "sql-injection",
    cwe: ["CWE-89"],
    severity: "high" as const,
    confidence: "high",
    location: { kind: "source" as const, file: "src/search.ts", line: 10 },
  };
}

describe("consolidation and coverage", () => {
  beforeAll(async () => {
    await ensureDatabase();
    await resetSchema();
  });

  afterAll(async () => {
    await getPool().end();
  });

  it("merges vulnerabilities on accepted duplicate link, records audit, and supports split", async () => {
    await ingest({
      tool: "tool-a",
      target: "merge-target",
      externalId: "merge-a",
      findings: [similarFinding("merge-a-1")],
    });
    await ingest({
      tool: "tool-b",
      target: "merge-target",
      externalId: "merge-b",
      findings: [similarFinding("merge-b-1")],
    });

    const db = getDb();
    const linkRows = await db.select().from(findingLinks);
    const link = linkRows.find((row) => row.state === "suggested");
    expect(link).toBeTruthy();

    const findingRows = await db.select().from(findings);
    const findingB = findingRows.find((row) => row.sourceFingerprint === "merge-b-1")!;
    const findingA = findingRows.find((row) => row.sourceFingerprint === "merge-a-1")!;
    expect(findingA.vulnerabilityId).not.toBe(findingB.vulnerabilityId);

    await decideLink(findingB.id, link!.id, actor, "accept");
    const afterMerge = await db.select().from(findings);
    const mergedA = afterMerge.find((row) => row.id === findingA.id)!;
    const mergedB = afterMerge.find((row) => row.id === findingB.id)!;
    expect(mergedA.vulnerabilityId).toBe(mergedB.vulnerabilityId);

    const vulnRows = await db.select().from(vulnerabilities);
    const mergedVuln = vulnRows.find((row) => row.id === mergedA.vulnerabilityId)!;
    const absorbed = vulnRows.find((row) => row.mergedIntoId === mergedVuln.id);
    expect(absorbed).toBeTruthy();

    const events = await db.select().from(vulnerabilityEvents);
    expect(events.some((event) => event.kind === "merge")).toBe(true);

    const queue = await listQueue({ campaign: "main", target: "merge-target", includeAccept: false, page: 1, pageSize: 20 });
    expect(queue.items).toHaveLength(1);
    expect(queue.items[0]?.memberCount).toBe(2);

    const detail = await getVulnerabilityDetail(mergedVuln.id);
    expect(detail?.merged_from?.length).toBe(1);

    await expectApiError(
      splitVulnerability(actor, mergedVuln.id, [findingA.id, findingB.id], "split all"),
      409,
      "cannot_split_all_findings",
    );
    const split = await splitVulnerability(actor, mergedVuln.id, [findingB.id], "distinct issue");
    const afterSplit = await db.select().from(findings);
    expect(afterSplit.find((row) => row.id === findingB.id)?.vulnerabilityId).toBe(split.newId);
    expect(afterSplit.find((row) => row.id === findingA.id)?.vulnerabilityId).toBe(mergedVuln.id);
    const splitEvents = await db.select().from(vulnerabilityEvents);
    expect(splitEvents.filter((event) => event.kind === "split")).toHaveLength(2);

    const queueAfterSplit = await listQueue({
      campaign: "main",
      target: "merge-target",
      includeAccept: false,
      page: 1,
      pageSize: 20,
    });
    expect(queueAfterSplit.items).toHaveLength(2);
  });

  it("stores declared and inferred coverage and gates rerun verification on it", async () => {
    await ingest({
      tool: "coverage-tool",
      target: "coverage-target",
      externalId: "cov-1",
      findings: [
        {
          source_fingerprint: "cov-finding",
          title: "Covered finding",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/app.ts", line: 5 },
        },
      ],
    });
    const clean = await ingest({
      tool: "coverage-tool",
      target: "coverage-target",
      externalId: "cov-2",
      findings: [],
      coverage: { subjects: [{ kind: "file", key: "src", match: "prefix" }] },
    });

    const db = getDb();
    const covRows = await db.select().from(runCoverage).where(eq(runCoverage.runId, clean.runId));
    expect(covRows).toHaveLength(1);
    expect(covRows[0]).toMatchObject({ subjectKind: "file", subjectKey: "src", matchMode: "prefix", source: "declared" });
    const runDetail = await getRun(clean.runId);
    expect(runDetail.coverage).toHaveLength(1);

    const finding = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "cov-finding")!;
    await expectApiError(
      recordVerification(finding.id, actor, {
        result: "verified",
        method: "rerun",
        note: "no run id",
      }),
      409,
      "coverage_insufficient",
    );

    const verified = await recordVerification(finding.id, actor, {
      result: "verified",
      method: "rerun",
      note: "clean rerun",
      runId: clean.runId,
    });
    const verificationRows = await db
      .select()
      .from(findingVerifications)
      .where(eq(findingVerifications.findingId, finding.id));
    expect(verificationRows[0]).toMatchObject({ coverageOk: true, force: false });

    const queue = await listQueue({ campaign: "main", target: "coverage-target", includeAccept: true, page: 1, pageSize: 20 });
    expect(queue.items[0]?.packet.lifecycle).toBe("done");
    expect(verified.verificationStatus).toBe("verified");

    // Uncovered run blocks verification unless forced with a reason.
    await ingest({
      tool: "coverage-tool",
      target: "uncovered-target",
      externalId: "unc-1",
      findings: [
        {
          source_fingerprint: "unc-finding",
          title: "Uncovered finding",
          severity: "high",
          confidence: "high",
          location: { kind: "source", file: "src/app.ts", line: 5 },
        },
      ],
    });
    const uncRun = await ingest({
      tool: "coverage-tool",
      target: "uncovered-target",
      externalId: "unc-2",
      findings: [],
    });
    const uncFinding = (await db.select().from(findings)).find((row) => row.sourceFingerprint === "unc-finding")!;
    await expectApiError(
      recordVerification(uncFinding.id, actor, {
        result: "verified",
        method: "rerun",
        note: "clean but unknown coverage",
        runId: uncRun.runId,
      }),
      409,
      "coverage_insufficient",
    );
    const forced = await recordVerification(uncFinding.id, actor, {
      result: "verified",
      method: "rerun",
      note: "checked another way",
      runId: uncRun.runId,
      force: true,
      reason: "no coverage metadata from legacy scanner",
    });
    expect(forced.verificationStatus).toBe("verified");
    const uncVerifications = await db
      .select()
      .from(findingVerifications)
      .where(eq(findingVerifications.findingId, uncFinding.id));
    expect(uncVerifications[0]).toMatchObject({ coverageOk: false, force: true });

    // Manual verification needs a note and is marked not coverage-backed.
    await expectApiError(
      recordVerification(uncFinding.id, actor, { result: "verified", method: "manual" }),
      400,
      "note_required",
    );
    const manual = await recordVerification(uncFinding.id, actor, {
      result: "verified",
      method: "manual",
      note: "manually inspected the change",
    });
    expect(manual.verificationStatus).toBe("verified");

    // Inferred coverage from scope for source-based tools.
    const inferred = await ingest({
      tool: "security-audit-skill",
      target: "inferred-target",
      externalId: "inf-1",
      findings: [],
      scope: ["src/"],
    });
    const inferredRows = await db.select().from(runCoverage).where(eq(runCoverage.runId, inferred.runId));
    expect(inferredRows).toHaveLength(1);
    expect(inferredRows[0]).toMatchObject({ subjectKind: "file", subjectKey: "src", source: "inferred" });
  });
});
