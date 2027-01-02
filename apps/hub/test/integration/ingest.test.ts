import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { eq } from "drizzle-orm";
import { IngestEnvelopeSchema, type IngestEnvelopeInput } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { findingEvents, findings, runArtifacts } from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { importTargetFiles, type UploadedFile } from "@/lib/ingest/upload";
import { recordVerification } from "@/lib/findings/service";
import type { Actor } from "@/lib/auth/api";

const databaseUrl = process.env.DATABASE_URL!;
const actor: Actor = {
  type: "system",
  label: "integration-test",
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
    if (!exists.rowCount) {
      await admin.query(`CREATE DATABASE "${databaseName.replace(/"/g, '""')}"`);
    }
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

function makeFinding(fingerprint: string, title: string, statusHint: "open" | "confirmed" = "open") {
  return {
    source_fingerprint: fingerprint,
    source_id: fingerprint,
    title,
    description: `${title} description`,
    severity: "high" as const,
    status_hint: statusHint,
    verification_hint: "not_assessed" as const,
    location: { kind: "source" as const, file: `src/${fingerprint}.ts`, line: 1 },
    evidence: { note: "test evidence" },
  };
}

function makeEnvelope(input: {
  externalId: string;
  findings: ReturnType<typeof makeFinding>[];
  campaign?: string;
  campaignCreate?: boolean;
  status?: "complete" | "partial";
}): IngestEnvelopeInput {
  return {
    tool: "test-tool",
    target: { slug: "integration-target", create: true, name: "Integration Target", kind: "repo" },
    campaign: input.campaign ?? "main",
    campaign_create: input.campaignCreate,
    run: {
      external_id: input.externalId,
      status: input.status ?? "complete",
      source_ref: "git:test",
    },
    findings: input.findings,
  };
}

async function findingRow(id: string) {
  const rows = await getDb().select().from(findings).where(eq(findings.id, id)).limit(1);
  return rows[0]!;
}

describe("ingest lifecycle", () => {
  let alphaId = "";
  let betaId = "";

  beforeAll(async () => {
    await ensureDatabase();
    await resetSchema();
  });

  afterAll(async () => {
    await getPool().end();
  });

  it("creates findings and is idempotent for the same run", async () => {
    const envelope = IngestEnvelopeSchema.parse(
      makeEnvelope({
        externalId: "run-1",
        findings: [makeFinding("alpha", "Alpha", "confirmed"), makeFinding("beta", "Beta", "open")],
      }),
    );
    const first = await ingestEnvelope(envelope, actor);
    expect(first.counts.created).toBe(2);

    const second = await ingestEnvelope(envelope, actor);
    expect(second.counts.created).toBe(0);

    const rows = await getDb().select().from(findings).where(eq(findings.tool, "test-tool"));
    expect(rows).toHaveLength(2);
    alphaId = rows.find((row) => row.sourceFingerprint === "alpha")!.id;
    betaId = rows.find((row) => row.sourceFingerprint === "beta")!.id;

    const createdEvents = await getDb()
      .select()
      .from(findingEvents)
      .where(eq(findingEvents.kind, "created"));
    expect(createdEvents).toHaveLength(2);
  });

  it("marks a finding missing from a complete run as not detected without changing status", async () => {
    const result = await ingestEnvelope(
      IngestEnvelopeSchema.parse(
        makeEnvelope({ externalId: "run-2", findings: [makeFinding("alpha", "Alpha", "confirmed")] }),
      ),
      actor,
    );
    expect(result.counts.notDetected).toBe(1);

    const beta = await findingRow(betaId);
    expect(beta.detectionState).toBe("not_detected");
    expect(beta.status).toBe("open");
    expect(beta.notDetectedSince).toBeTruthy();
  });

  it("does not reconcile a partial run", async () => {
    const result = await ingestEnvelope(
      IngestEnvelopeSchema.parse(
        makeEnvelope({ externalId: "run-partial", findings: [], status: "partial" }),
      ),
      actor,
    );
    expect(result.counts.notDetected).toBe(0);
    const alpha = await findingRow(alphaId);
    expect(alpha.detectionState).toBe("detected");
  });

  it("reopens a verified finding when a later run still detects it", async () => {
    await recordVerification(betaId, actor, {
      result: "verified",
      method: "manual",
      note: "fixed in the test build (manually checked)",
    });
    let beta = await findingRow(betaId);
    expect(beta.status).toBe("fixed");
    expect(beta.verificationStatus).toBe("verified");
    expect(beta.verificationSource).toBe("hub");

    const result = await ingestEnvelope(
      IngestEnvelopeSchema.parse(
        makeEnvelope({ externalId: "run-3", findings: [makeFinding("beta", "Beta", "confirmed")] }),
      ),
      actor,
    );
    expect(result.counts.reopened).toBe(1);

    beta = await findingRow(betaId);
    expect(beta.status).toBe("confirmed");
    expect(beta.verificationStatus).toBe("unverified");
    expect(beta.detectionState).toBe("detected");
    expect(beta.statusSource).toBe("hub");

    const regressionEvents = await getDb()
      .select()
      .from(findingEvents)
      .where(eq(findingEvents.kind, "regressed"));
    expect(regressionEvents.length).toBeGreaterThanOrEqual(1);
  });

  it("isolates campaign findings from main", async () => {
    const result = await ingestEnvelope(
      IngestEnvelopeSchema.parse(
        makeEnvelope({
          externalId: "run-experiment",
          campaign: "experiment",
          campaignCreate: true,
          findings: [makeFinding("alpha", "Alpha", "confirmed")],
        }),
      ),
      actor,
    );
    expect(result.counts.created).toBe(1);

    const alphaMain = await findingRow(alphaId);
    const all = await getDb().select().from(findings).where(eq(findings.tool, "test-tool"));
    expect(all).toHaveLength(3);
    const experiment = all.find(
      (row) => row.sourceFingerprint === "alpha" && row.campaignId !== alphaMain.campaignId,
    );
    expect(experiment).toBeTruthy();
  });

  it("rejects an unknown campaign unless creation is explicit", async () => {
    await expect(
      ingestEnvelope(
        IngestEnvelopeSchema.parse(
          makeEnvelope({ externalId: "run-bad-campaign", campaign: "typo-campaign", findings: [] }),
        ),
        actor,
      ),
    ).rejects.toMatchObject({ status: 400, code: "campaign_not_found" });
  });

  it("imports findings.json from the target upload and stores associated files as artifacts", async () => {
    const sixPhase = [
      {
        verdict: "confirmed",
        fingerprint: "import-sqli",
        title: "Imported SQL injection",
        description: "A finding uploaded from the target screen.",
        severity: { overall_severity: "high" },
        confidence: { score: "high" },
      },
    ];
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep" } },
          results: [
            {
              ruleId: "rule-1",
              level: "warning",
              message: { text: "Associated SARIF finding" },
              locations: [{ physicalLocation: { artifactLocation: { uri: "src/x.js" } } }],
            },
          ],
        },
      ],
    };
    const files: UploadedFile[] = [
      {
        filename: "findings.json",
        contentType: "application/json",
        size: 0,
        text: JSON.stringify(sixPhase),
      },
      {
        filename: "audit.sarif",
        contentType: "application/json",
        size: 0,
        text: JSON.stringify(sarif),
      },
      {
        filename: "FINAL-REPORT.md",
        contentType: "text/markdown",
        size: 0,
        text: "# Final report\n\nThe audit is complete.",
      },
      {
        filename: "baseline.json",
        contentType: "application/json",
        size: 0,
        text: JSON.stringify({ baseline: true }),
      },
    ];

    const result = await importTargetFiles(
      {
        targetSlug: "integration-target",
        campaign: "main",
        sourceRef: "git:upload",
        files,
      },
      actor,
    );

    expect(result.primaryFilename).toBe("findings.json");
    expect(result.counts.created).toBeGreaterThanOrEqual(1);
    expect(result.artifacts).toHaveLength(4);

    const artifacts = await getDb()
      .select()
      .from(runArtifacts)
      .where(eq(runArtifacts.runId, result.runId))
      .orderBy(runArtifacts.createdAt);
    expect(artifacts).toHaveLength(4);
    const kinds = artifacts.map((artifact) => artifact.kind).sort();
    expect(kinds).toEqual(["baseline", "findings", "report", "sarif"]);
    expect(artifacts.find((artifact) => artifact.filename === "FINAL-REPORT.md")?.content).toContain(
      "The audit is complete.",
    );

    const imported = await getDb()
      .select()
      .from(findings)
      .where(eq(findings.sourceFingerprint, "import-sqli"));
    expect(imported).toHaveLength(1);
    expect(imported[0]?.tool).toBe("security-audit-skill");
  });

  it("treats an empty findings.json as a complete clean run", async () => {
    const result = await importTargetFiles(
      {
        targetSlug: "integration-target",
        campaign: "main",
        files: [
          { filename: "findings.json", contentType: "application/json", size: 0, text: "[]" },
          {
            filename: "FINAL-REPORT.md",
            contentType: "text/markdown",
            size: 0,
            text: "# Clean audit\n\nNo findings.",
          },
        ],
      },
      actor,
    );

    expect(result.primaryFilename).toBe("findings.json");
    expect(result.counts.notDetected).toBeGreaterThanOrEqual(1);

    const imported = await getDb()
      .select()
      .from(findings)
      .where(eq(findings.sourceFingerprint, "import-sqli"));
    expect(imported[0]?.detectionState).toBe("not_detected");
  });

  it("imports an Aikido export from the target upload", async () => {
    const aikido = await readFile(new URL("../../../../fixtures/aikido/findings.json", import.meta.url), "utf8");
    const result = await importTargetFiles(
      {
        targetSlug: "integration-target",
        campaign: "main",
        files: [
          {
            filename: "aikido-findings.json",
            contentType: "application/json",
            size: 0,
            text: aikido,
          },
        ],
      },
      actor,
    );

    expect(result.primaryFilename).toBe("aikido-findings.json");
    const imported = await getDb()
      .select()
      .from(findings)
      .where(eq(findings.sourceFingerprint, "aikido:1"));
    expect(imported).toHaveLength(1);
    expect(imported[0]?.tool).toBe("aikido");
    expect(imported[0]?.severity).toBe("critical");
  });

  it("imports a Trivy JSON report from the target upload", async () => {
    const trivy = await readFile(new URL("../../../../fixtures/trivy/findings.json", import.meta.url), "utf8");
    const result = await importTargetFiles(
      {
        targetSlug: "integration-target",
        campaign: "main",
        files: [
          {
            filename: "trivy-report.json",
            contentType: "application/json",
            size: 0,
            text: trivy,
          },
        ],
      },
      actor,
    );

    expect(result.primaryFilename).toBe("trivy-report.json");
    const imported = await getDb().select().from(findings).where(eq(findings.tool, "trivy"));
    expect(imported).toHaveLength(4);
    const osVulnerability = imported.find(
      (finding) =>
        finding.sourceFingerprint ===
        "trivy:vulnerability:cve-2024-9143:libcrypto3::acme-billing-api:latest (alpine 3.20.3)",
    );
    expect(osVulnerability?.severity).toBe("high");
    expect(osVulnerability?.status).toBe("open");
  });

  it("rejects uploads without a findings file or with invalid findings JSON", async () => {
    await expect(
      importTargetFiles(
        {
          targetSlug: "integration-target",
          campaign: "main",
          files: [
            { filename: "FINAL-REPORT.md", contentType: "text/markdown", size: 0, text: "# report" },
          ],
        },
        actor,
      ),
    ).rejects.toMatchObject({ status: 400, code: "no_findings" });

    await expect(
      importTargetFiles(
        {
          targetSlug: "integration-target",
          campaign: "main",
          files: [
            { filename: "findings.json", contentType: "application/json", size: 0, text: "{not json" },
          ],
        },
        actor,
      ),
    ).rejects.toMatchObject({ status: 400, code: "invalid_findings" });

    await expect(
      importTargetFiles(
        {
          targetSlug: "integration-target",
          campaign: "main",
          files: [
            { filename: "payload.exe", contentType: "application/octet-stream", size: 0, text: "MZ" },
          ],
        },
        actor,
      ),
    ).rejects.toMatchObject({ status: 400, code: "unsupported_file" });

    const sixPhase = JSON.stringify([
      { verdict: "confirmed", fingerprint: "dupe-1", title: "One", description: "x" },
    ]);
    await expect(
      importTargetFiles(
        {
          targetSlug: "integration-target",
          campaign: "main",
          files: [
            { filename: "findings.json", contentType: "application/json", size: 0, text: sixPhase },
            { filename: "other-findings.json", contentType: "application/json", size: 0, text: sixPhase },
          ],
        },
        actor,
      ),
    ).rejects.toMatchObject({ status: 400, code: "multiple_findings" });
  });
});
