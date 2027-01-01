import { FindingUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getFinding, updateFinding } from "@/lib/findings/service";
import { agentContext } from "@/lib/findings/prompt";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(_req, "read");
    const { id } = await params;
    const detail = await getFinding(id);
    return Response.json({ ...detail, agent: agentContext(detail) });
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(FindingUpdateSchema, await readJson(req));
    const detail = await updateFinding(id, actor, {
      status: input.status,
      verificationStatus: input.verification_status,
      note: input.note,
      riskAcceptedUntil: input.risk_accepted_until,
      riskAcceptedReason: input.risk_accepted_reason,
    });
    return Response.json({ ...detail, agent: agentContext(detail) });
  } catch (error) {
    return jsonError(error);
  }
}
