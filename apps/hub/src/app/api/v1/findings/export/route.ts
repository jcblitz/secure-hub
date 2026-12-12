import { authenticateRequest } from "@/lib/auth/api";
import { filtersFromSearchParams } from "@/lib/findings/filters";
import { listFindings } from "@/lib/findings/service";
import { jsonError } from "@/lib/http";

function csvEscape(value: unknown): string {
  const text = value === null || value === undefined ? "" : String(value);
  return `"${text.replace(/"/g, '""')}"`;
}

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    const format = url.searchParams.get("format") ?? "json";
    if (format !== "json" && format !== "csv") {
      return Response.json({ error: { code: "invalid_format", message: "format must be json or csv" } }, { status: 400 });
    }
    const filters = { ...filtersFromSearchParams(url.searchParams), page: 1, pageSize: 200 };
    const all: Awaited<ReturnType<typeof listFindings>>["items"] = [];
    let total = 0;
    for (let page = 1; page <= 50; page += 1) {
      const result = await listFindings({ ...filters, page });
      all.push(...result.items);
      total = result.total;
      if (all.length >= total || result.items.length < 200) break;
    }

    if (format === "json") {
      return new Response(JSON.stringify({ items: all, total }, null, 2), {
        headers: {
          "content-type": "application/json; charset=utf-8",
          "content-disposition": `attachment; filename="secure-hub-findings.json"`,
        },
      });
    }

    const header = [
      "id",
      "title",
      "severity",
      "status",
      "verification_status",
      "detection_state",
      "tool",
      "target",
      "campaign",
      "category",
      "cwe",
      "location",
      "source_fingerprint",
      "last_seen_at",
      "created_at",
    ];
    const lines = [header.join(",")];
    for (const item of all) {
      const location = item.location as Record<string, unknown> | null;
      const locationText =
        location && typeof location.file === "string"
          ? `${location.file}${typeof location.line === "number" ? `:${location.line}` : ""}`
          : location && typeof location.url === "string"
            ? location.url
            : "";
      lines.push(
        [
          item.id,
          item.title,
          item.severity,
          item.status,
          item.verificationStatus,
          item.detectionState,
          item.tool,
          item.target.slug,
          item.campaign.slug,
          item.category,
          item.cwe.join(";"),
          locationText,
          item.sourceFingerprint,
          item.lastSeenAt?.toISOString?.() ?? "",
          item.createdAt?.toISOString?.() ?? "",
        ]
          .map(csvEscape)
          .join(","),
      );
    }
    return new Response(`${lines.join("\n")}\n`, {
      headers: {
        "content-type": "text/csv; charset=utf-8",
        "content-disposition": `attachment; filename="secure-hub-findings.csv"`,
      },
    });
  } catch (error) {
    return jsonError(error);
  }
}
