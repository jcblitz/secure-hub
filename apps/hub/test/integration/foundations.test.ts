import { readFile, readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import pg from "pg";
import { getPool } from "@/db/client";

const databaseUrl = process.env.DATABASE_URL!;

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

async function resetEmpty(): Promise<void> {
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
  } finally {
    await client.end();
  }
}

describe("phase 0 migration backfill", () => {
  beforeAll(async () => {
    await ensureDatabase();
    await resetEmpty();
  });

  afterAll(async () => {
    await getPool().end().catch(() => undefined);
  });

  it("backfills existing findings into vulnerabilities and adds target context defaults", async () => {
    const client = new pg.Client({ connectionString: databaseUrl });
    await client.connect();
    try {
      const migrationsDir = fileURLToPath(new URL("../../drizzle", import.meta.url));
      const files = (await readdir(migrationsDir)).filter((file) => file.endsWith(".sql")).sort();
      for (const file of ["0000_init.sql", "0001_run_artifacts.sql"]) {
        expect(files).toContain(file);
        await client.query(await readFile(path.join(migrationsDir, file), "utf8"));
      }
      const targetId = "11111111-1111-4111-8111-111111111111";
      const campaignId = "22222222-2222-4222-8222-222222222222";
      const findingId = "33333333-3333-4333-8333-333333333333";
      await client.query(
        `INSERT INTO targets (id, slug, name) VALUES ($1, 'legacy-target', 'Legacy Target')`,
        [targetId],
      );
      await client.query(
        `INSERT INTO campaigns (id, slug, name, is_default) VALUES ($1, 'main', 'main', true)`,
        [campaignId],
      );
      await client.query(
        `INSERT INTO findings (id, target_id, campaign_id, tool, identity_hash, title, severity, cwe)
         VALUES ($1, $2, $3, 'legacy-tool', 'legacy-hash', 'Legacy finding', 'info', ARRAY['CWE-89'])`,
        [findingId, targetId, campaignId],
      );

      await client.query(await readFile(path.join(migrationsDir, "0002_decision_foundation.sql"), "utf8"));

      const vulns = await client.query(
        `SELECT id, identity_hash, title, primary_cwe FROM vulnerabilities WHERE identity_hash = 'legacy-hash'`,
      );
      expect(vulns.rowCount).toBe(1);
      expect(vulns.rows[0]).toMatchObject({ title: "Legacy finding", primary_cwe: "CWE-89" });

      const finding = await client.query(
        `SELECT vulnerability_id FROM findings WHERE id = $1`,
        [findingId],
      );
      expect(finding.rows[0].vulnerability_id).toBe(vulns.rows[0].id);

      const target = await client.query(
        `SELECT criticality, environment FROM targets WHERE id = $1`,
        [targetId],
      );
      expect(target.rows[0]).toMatchObject({ criticality: "unknown", environment: "unknown" });

      // New severity constraint accepts unscored.
      await client.query(`UPDATE findings SET severity = 'unscored' WHERE id = $1`, [findingId]);
      const unscored = await client.query(`SELECT severity FROM findings WHERE id = $1`, [findingId]);
      expect(unscored.rows[0].severity).toBe("unscored");
    } finally {
      await client.end();
    }
  });
});
