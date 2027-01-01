import { authenticateRequest } from "@/lib/auth/api";
import { draftPlansForCluster } from "@/lib/remediation/clusters";
import { jsonError } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    return Response.json(await draftPlansForCluster(actor, id));
  } catch (error) {
    return jsonError(error);
  }
}
