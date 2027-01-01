import { authenticateRequest } from "@/lib/auth/api";
import { ApiError, jsonError } from "@/lib/http";
import { getMetrics } from "@/lib/metrics/service";

function parseDateParam(value: string | null, name: string): Date | undefined {
  if (!value) return undefined;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) throw new ApiError(400, "invalid_filter", `${name} must be a valid date`);
  return date;
}

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    const metrics = await getMetrics({
      campaign: url.searchParams.get("campaign")?.trim() || undefined,
      target: url.searchParams.get("target")?.trim() || undefined,
      from: parseDateParam(url.searchParams.get("from"), "from"),
      to: parseDateParam(url.searchParams.get("to"), "to"),
    });
    return Response.json(metrics);
  } catch (error) {
    return jsonError(error);
  }
}
