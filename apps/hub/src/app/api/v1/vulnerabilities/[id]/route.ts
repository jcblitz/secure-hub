import { authenticateRequest } from "@/lib/auth/api";
import { getVulnerabilityDetail } from "@/lib/decisions/service";
import { ApiError, jsonError } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    const detail = await getVulnerabilityDetail(id);
    if (!detail) throw new ApiError(404, "vulnerability_not_found", "Vulnerability not found");
    return Response.json(detail);
  } catch (error) {
    return jsonError(error);
  }
}
