import { RemediationPlanUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getPlan, updatePlan } from "@/lib/remediation/plans";
import { ApiError, jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    const plan = await getPlan(id);
    if (!plan) throw new ApiError(404, "plan_not_found", "Remediation plan not found");
    return Response.json(plan);
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(RemediationPlanUpdateSchema, await readJson(req));
    const plan = await updatePlan(actor, id, input);
    return Response.json(plan);
  } catch (error) {
    return jsonError(error);
  }
}
