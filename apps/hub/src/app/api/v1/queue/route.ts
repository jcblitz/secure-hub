import { authenticateRequest } from "@/lib/auth/api";
import { queueFiltersFromSearchParams } from "@/lib/decisions/filters";
import { listQueue, listPolicySummary } from "@/lib/decisions/service";
import { jsonError } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    const filters = queueFiltersFromSearchParams(url.searchParams);
    const [result, policy] = await Promise.all([listQueue(filters), listPolicySummary()]);
    return Response.json({
      ...result,
      policy: { id: policy.id, version: policy.version, lanes: policy.lanes },
    });
  } catch (error) {
    return jsonError(error);
  }
}
