import { ClusterUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { deleteCluster, getCluster, updateCluster } from "@/lib/remediation/clusters";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    return Response.json(await getCluster(id));
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(ClusterUpdateSchema, await readJson(req));
    return Response.json(await updateCluster(actor, id, input));
  } catch (error) {
    return jsonError(error);
  }
}

export async function DELETE(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { id } = await params;
    return Response.json(await deleteCluster(id));
  } catch (error) {
    return jsonError(error);
  }
}
