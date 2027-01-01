import { TargetUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getTarget, updateTarget } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { slug } = await params;
    return Response.json(await getTarget(slug));
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { slug } = await params;
    const input = parseOrThrow(TargetUpdateSchema, await readJson(req));
    const target = await updateTarget(slug, {
      name: input.name,
      kind: input.kind,
      externalRef: input.external_ref,
      description: input.description,
      criticality: input.criticality,
      owner: input.owner,
      environment: input.environment,
    });
    return Response.json(target);
  } catch (error) {
    return jsonError(error);
  }
}
