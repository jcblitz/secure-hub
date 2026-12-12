import { authenticateRequest } from "@/lib/auth/api";
import { getRun } from "@/lib/catalog/service";
import { jsonError } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    return Response.json(await getRun(id));
  } catch (error) {
    return jsonError(error);
  }
}
