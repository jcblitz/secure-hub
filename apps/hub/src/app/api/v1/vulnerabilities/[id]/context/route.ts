import { VulnerabilityContextSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { putContext, getContextForVulnerability } from "@/lib/context/service";
import { getVulnerabilityDetail } from "@/lib/decisions/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    return Response.json({ context: await getContextForVulnerability(id) });
  } catch (error) {
    return jsonError(error);
  }
}

export async function PUT(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(VulnerabilityContextSchema, await readJson(req));
    const context = await putContext(actor, id, input);
    const detail = await getVulnerabilityDetail(id);
    return Response.json({ context, packet: detail?.packet ?? null, vulnerability: detail });
  } catch (error) {
    return jsonError(error);
  }
}
