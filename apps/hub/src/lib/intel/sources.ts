export interface ParsedIntelRow {
  identifierType: "cve" | "ghsa" | "osv" | "other";
  identifier: string;
  source: "kev" | "epss" | "osv" | "nvd" | "other";
  data: Record<string, unknown>;
  asOfDate: string | null;
}

function toDateOnly(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const match = value.match(/^(\d{4}-\d{2}-\d{2})/);
  return match ? match[1]! : null;
}

export function parseKevFeed(input: unknown): { rows: ParsedIntelRow[]; asOfDate: string | null } {
  const root = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  const items = Array.isArray(root.vulnerabilities) ? root.vulnerabilities : [];
  const rows: ParsedIntelRow[] = [];
  for (const raw of items) {
    if (!raw || typeof raw !== "object") continue;
    const item = raw as Record<string, unknown>;
    const cve = typeof item.cveID === "string" ? item.cveID.trim().toUpperCase() : "";
    if (!cve) continue;
    rows.push({
      identifierType: "cve",
      identifier: cve,
      source: "kev",
      asOfDate: toDateOnly(root.dateReleased) ?? toDateOnly(item.dateAdded),
      data: {
        vendor: item.vendorProject,
        product: item.product,
        name: item.vulnerabilityName,
        date_added: toDateOnly(item.dateAdded),
        due_date: toDateOnly(item.dueDate),
        ransomware: item.knownRansomwareCampaignUse,
        required_action: item.requiredAction,
        notes: item.notes,
      },
    });
  }
  return { rows, asOfDate: toDateOnly(root.dateReleased) };
}

export function parseEpssCsv(text: string): { rows: ParsedIntelRow[]; asOfDate: string | null } {
  const lines = text.split(/\r?\n/);
  let asOfDate: string | null = null;
  const rows: ParsedIntelRow[] = [];
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("#")) {
      const match = line.match(/score_date:([^,]+)/);
      if (match) asOfDate = match[1]!.trim().slice(0, 10);
      continue;
    }
    if (/^cve\s*,/i.test(line)) continue;
    const parts = line.split(",");
    if (parts.length < 2) continue;
    const cve = parts[0]!.trim().toUpperCase();
    const epss = Number(parts[1]);
    if (!/^CVE-/i.test(cve) || !Number.isFinite(epss)) continue;
    const percentile = parts[2] !== undefined ? Number(parts[2]) : undefined;
    rows.push({
      identifierType: "cve",
      identifier: cve,
      source: "epss",
      asOfDate,
      data: {
        epss,
        percentile: percentile !== undefined && Number.isFinite(percentile) ? percentile : undefined,
      },
    });
  }
  return { rows, asOfDate };
}
