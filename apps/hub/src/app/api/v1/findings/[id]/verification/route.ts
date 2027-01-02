import { VerificationCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { recordVerification } from "@/lib/findings/service";
import { agentContext } from "@/lib/findings/prompt";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(VerificationCreateSchema, await readJson(req));
    const detail = await recordVerification(id, actor, {
      result: input.result,
      method: input.method,
      note: input.note,
      evidence: input.evidence,
      runId: input.run_id,
      force: input.force,
      reason: input.reason,
    });
    return Response.json({ ...detail, agent: agentContext(detail) });
  } catch (error) {
    return jsonError(error);
  }
}
