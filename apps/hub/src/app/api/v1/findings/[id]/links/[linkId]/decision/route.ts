import { LinkDecisionSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { decideLink } from "@/lib/findings/service";
import { agentContext } from "@/lib/findings/prompt";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(
  req: Request,
  { params }: { params: Promise<{ id: string; linkId: string }> },
) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id, linkId } = await params;
    const input = parseOrThrow(LinkDecisionSchema, await readJson(req));
    const detail = await decideLink(id, linkId, actor, input.decision);
    return Response.json({ ...detail, agent: agentContext(detail) });
  } catch (error) {
    return jsonError(error);
  }
}
