import { CampaignUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { updateCampaign } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function PATCH(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { slug } = await params;
    const input = parseOrThrow(CampaignUpdateSchema, await readJson(req));
    return Response.json(await updateCampaign(slug, input));
  } catch (error) {
    return jsonError(error);
  }
}
