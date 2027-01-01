import { DecisionPolicySchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { getActivePolicy, savePolicy } from "@/lib/decisions/policy";
import { recomputeAllPackets } from "@/lib/decisions/packets";
import { listIntelSyncs } from "@/lib/intel/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function GET(req: Request) {
  try {
    await authenticateRequest(req, "read");
    const [policy, intel] = await Promise.all([getActivePolicy(), listIntelSyncs()]);
    return Response.json({ policy, intel_syncs: intel });
  } catch (error) {
    return jsonError(error);
  }
}

export async function PUT(req: Request) {
  try {
    await authenticateRequest(req, "write");
    const input = parseOrThrow(DecisionPolicySchema, await readJson(req));
    const policy = await savePolicy(input);
    const recomputed = await recomputeAllPackets();
    return Response.json({ policy, recomputed });
  } catch (error) {
    return jsonError(error);
  }
}
