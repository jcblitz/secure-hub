import { authenticateRequest } from "@/lib/auth/api";
import { filtersFromSearchParams } from "@/lib/findings/filters";
import { getFindingStats } from "@/lib/findings/service";
import { jsonError } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    return Response.json(await getFindingStats(filtersFromSearchParams(url.searchParams)));
  } catch (error) {
    return jsonError(error);
  }
}
