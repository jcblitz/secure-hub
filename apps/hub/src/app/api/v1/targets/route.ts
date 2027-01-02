import { TargetCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { createTarget, listTargets } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const campaign = new URL(req.url).searchParams.get("campaign") ?? undefined;
    return Response.json({ items: await listTargets(campaign) });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request) {
  try {
    await authenticateRequest(req, "write");
    const input = parseOrThrow(TargetCreateSchema, await readJson(req));
    const target = await createTarget({
      slug: input.slug,
      name: input.name,
      kind: input.kind,
      externalRef: input.external_ref,
      description: input.description,
      labels: input.labels,
      criticality: input.criticality,
      owner: input.owner,
      environment: input.environment,
    });
    return Response.json(target, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
