import { ClusterCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { createCluster, listClusters, suggestClusters } from "@/lib/remediation/clusters";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const url = new URL(req.url);
    const filters = {
      target: url.searchParams.get("target") ?? undefined,
      campaign: url.searchParams.get("campaign") ?? undefined,
    };
    const [items, suggestions] = await Promise.all([listClusters(filters), suggestClusters(filters)]);
    return Response.json({ items, suggestions });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request) {
  try {
    const actor = await authenticateRequest(req, "write");
    const input = parseOrThrow(ClusterCreateSchema, await readJson(req));
    const cluster = await createCluster(actor, {
      target: input.target,
      campaign: input.campaign,
      title: input.title,
      weakness_cwe: input.weakness_cwe,
      owner: input.owner,
    });
    return Response.json(cluster, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
