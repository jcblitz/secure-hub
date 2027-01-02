import { ClusterMembersSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { addClusterVulnerabilities, removeClusterVulnerabilities } from "@/lib/remediation/clusters";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(ClusterMembersSchema, await readJson(req));
    return Response.json(await addClusterVulnerabilities(actor, id, input.vulnerability_ids));
  } catch (error) {
    return jsonError(error);
  }
}

export async function DELETE(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(ClusterMembersSchema, await readJson(req));
    return Response.json(await removeClusterVulnerabilities(id, input.vulnerability_ids));
  } catch (error) {
    return jsonError(error);
  }
}
