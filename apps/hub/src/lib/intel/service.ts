import { readFile } from "node:fs/promises";
import { eq, inArray } from "drizzle-orm";
import { extractAdvisoryIds } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { findings, intelIndicators, intelSyncs } from "@/db/schema";
import { recomputeAllPackets } from "@/lib/decisions/packets";
import { parseEpssCsv, parseKevFeed, type ParsedIntelRow } from "./sources";

const KEV_URL =
  process.env.KEV_FEED_URL ??
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const EPSS_API = "https://api.first.org/data/v1/epss";

export interface SyncResult {
  source: string;
  records: number;
  as_of_date: string | null;
  error?: string;
}

async function upsertIndicators(rows: ParsedIntelRow[]): Promise<void> {
  const db = getDb();
  const now = new Date();
  for (const row of rows) {
    await db
      .insert(intelIndicators)
      .values({
        identifierType: row.identifierType,
        identifier: row.identifier,
        source: row.source,
        data: row.data,
        asOfDate: row.asOfDate,
        fetchedAt: now,
      })
      .onConflictDoUpdate({
        target: [intelIndicators.identifierType, intelIndicators.identifier, intelIndicators.source],
        set: { data: row.data, asOfDate: row.asOfDate, fetchedAt: now },
      });
  }
}

async function recordSync(source: string, recordCount: number, asOfDate: string | null): Promise<void> {
  const db = getDb();
  const now = new Date();
  await db
    .insert(intelSyncs)
    .values({
      source,
      lastSuccessAt: now,
      asOfDate,
      recordCount,
      lastError: null,
      updatedAt: now,
    })
    .onConflictDoUpdate({
      target: intelSyncs.source,
      set: { lastSuccessAt: now, asOfDate, recordCount, lastError: null, updatedAt: now },
    });
}

async function recordSyncError(source: string, message: string): Promise<void> {
  const db = getDb();
  const existing = await db.select().from(intelSyncs).where(eq(intelSyncs.source, source)).limit(1);
  if (existing[0]) {
    await db
      .update(intelSyncs)
      .set({ lastError: message, updatedAt: new Date() })
      .where(eq(intelSyncs.source, source));
  }
}

export async function syncKev(options: { file?: string; url?: string } = {}): Promise<SyncResult> {
  try {
    let text: string;
    if (options.file) text = await readFile(options.file, "utf8");
    else {
      const response = await fetch(options.url ?? KEV_URL);
      if (!response.ok) throw new Error(`KEV fetch failed: ${response.status}`);
      text = await response.text();
    }
    const parsed = parseKevFeed(JSON.parse(text));
    await upsertIndicators(parsed.rows);
    await recordSync("kev", parsed.rows.length, parsed.asOfDate);
    return { source: "kev", records: parsed.rows.length, as_of_date: parsed.asOfDate };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await recordSyncError("kev", message);
    return { source: "kev", records: 0, as_of_date: null, error: message };
  }
}

async function collectCveIds(): Promise<string[]> {
  const db = getDb();
  const rows = await db
    .select({
      advisoryIds: findings.advisoryIds,
      evidence: findings.evidence,
      sourceMetadata: findings.sourceMetadata,
    })
    .from(findings);
  const out = new Set<string>();
  for (const row of rows) {
    for (const id of extractAdvisoryIds({
      advisory_ids: row.advisoryIds,
      evidence: (row.evidence ?? undefined) as Record<string, unknown> | undefined,
      sourceMetadata: (row.sourceMetadata ?? undefined) as Record<string, unknown> | undefined,
    })) {
      if (/^CVE-/i.test(id)) out.add(id);
    }
  }
  return [...out].sort();
}

export async function syncEpss(options: { file?: string; url?: string } = {}): Promise<SyncResult> {
  try {
    let parsed: { rows: ParsedIntelRow[]; asOfDate: string | null };
    if (options.file) {
      parsed = parseEpssCsv(await readFile(options.file, "utf8"));
    } else {
      const cves = await collectCveIds();
      const rows: ParsedIntelRow[] = [];
      const dates: string[] = [];
      for (let index = 0; index < cves.length; index += 100) {
        const batch = cves.slice(index, index + 100);
        const base = options.url ?? EPSS_API;
        const url = `${base}?cve=${encodeURIComponent(batch.join(","))}`;
        const response = await fetch(url);
        if (!response.ok) throw new Error(`EPSS fetch failed: ${response.status}`);
        const payload = (await response.json()) as {
          data?: Array<{ cve?: string; epss?: string; percentile?: string; date?: string }>;
        };
        for (const entry of payload.data ?? []) {
          const cve = entry.cve?.toUpperCase();
          const score = Number(entry.epss);
          if (!cve || !Number.isFinite(score)) continue;
          const percentile = entry.percentile !== undefined ? Number(entry.percentile) : undefined;
          const date = entry.date ? entry.date.slice(0, 10) : null;
          if (date) dates.push(date);
          rows.push({
            identifierType: "cve",
            identifier: cve,
            source: "epss",
            asOfDate: date,
            data: { epss: score, percentile },
          });
        }
      }
      const asOfDate = dates.length ? dates.sort().at(-1)! : null;
      parsed = { rows, asOfDate };
    }
    await upsertIndicators(parsed.rows);
    await recordSync("epss", parsed.rows.length, parsed.asOfDate);
    return { source: "epss", records: parsed.rows.length, as_of_date: parsed.asOfDate };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    await recordSyncError("epss", message);
    return { source: "epss", records: 0, as_of_date: null, error: message };
  }
}

export async function listIntelSyncs() {
  const db = getDb();
  return db.select().from(intelSyncs).orderBy(intelSyncs.source);
}

export async function recomputeAfterIntelSync(): Promise<number> {
  return recomputeAllPackets();
}
