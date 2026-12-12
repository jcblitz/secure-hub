import { CampaignCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { createCampaign, listCampaigns } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    return Response.json({ items: await listCampaigns() });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request) {
  try {
    await authenticateRequest(req, "write");
    const input = parseOrThrow(CampaignCreateSchema, await readJson(req));
    await createCampaign({ slug: input.slug, name: input.name, description: input.description });
    return Response.json({ items: await listCampaigns() }, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
