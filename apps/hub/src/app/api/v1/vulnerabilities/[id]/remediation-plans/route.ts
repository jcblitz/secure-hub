import { RemediationPlanCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { createPlan, listPlans } from "@/lib/remediation/plans";
import { jsonError, parseOrThrow, readOptionalJson } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    return Response.json({ items: await listPlans(id) });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(RemediationPlanCreateSchema, await readOptionalJson(req));
    const plan = await createPlan(actor, id, input);
    return Response.json(plan, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
