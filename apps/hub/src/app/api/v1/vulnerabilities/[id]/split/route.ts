import { SplitVulnerabilitySchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getVulnerabilityDetail } from "@/lib/decisions/service";
import { splitVulnerability } from "@/lib/vulnerabilities/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(SplitVulnerabilitySchema, await readJson(req));
    const result = await splitVulnerability(actor, id, input.finding_ids, input.note);
    const [original, created] = await Promise.all([
      getVulnerabilityDetail(result.originalId),
      getVulnerabilityDetail(result.newId),
    ]);
    return Response.json({ original_id: result.originalId, new_id: result.newId, original, new_vulnerability: created });
  } catch (error) {
    return jsonError(error);
  }
}
