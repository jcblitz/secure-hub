import { authenticateRequest } from "@/lib/auth/api";
import { listRuns } from "@/lib/catalog/service";
import { jsonError } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    return Response.json(
      await listRuns({
        target: url.searchParams.get("target") ?? undefined,
        campaign: url.searchParams.get("campaign") ?? undefined,
        tool: url.searchParams.get("tool") ?? undefined,
        page: Number(url.searchParams.get("page") ?? "1"),
        pageSize: Number(url.searchParams.get("page_size") ?? "50"),
      }),
    );
  } catch (error) {
    return jsonError(error);
  }
}
