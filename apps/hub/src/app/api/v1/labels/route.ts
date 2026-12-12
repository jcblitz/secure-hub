import { LabelCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { createLabel, listLabels } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const campaign = new URL(req.url).searchParams.get("campaign") ?? undefined;
    return Response.json({ items: await listLabels(campaign) });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request) {
  try {
    await authenticateRequest(req, "write");
    const input = parseOrThrow(LabelCreateSchema, await readJson(req));
    await createLabel(input.name, input.color);
    const campaign = new URL(req.url).searchParams.get("campaign") ?? undefined;
    return Response.json({ items: await listLabels(campaign) }, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
