import { MergeVulnerabilitySchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getVulnerabilityDetail } from "@/lib/decisions/service";
import { mergeVulnerabilities } from "@/lib/vulnerabilities/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(MergeVulnerabilitySchema, await readJson(req));
    const result = await mergeVulnerabilities(actor, id, input.other_vulnerability_id, input.note);
    const detail = await getVulnerabilityDetail(result.canonicalId);
    return Response.json({ ...result, vulnerability: detail });
  } catch (error) {
    return jsonError(error);
  }
}
