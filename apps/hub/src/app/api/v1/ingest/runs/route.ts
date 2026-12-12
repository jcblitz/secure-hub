import { IngestEnvelopeSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { ingestEnvelope } from "@/lib/ingest/service";
import { ApiError, jsonError, parseOrThrow, readJson } from "@/lib/http";
import { getEnv } from "@/lib/env";

const MAX_BODY_BYTES = 10 * 1024 * 1024;

export async function POST(req: Request) {
  try {
    const actor = await authenticateRequest(req, "ingest");
    const length = Number(req.headers.get("content-length") ?? "0");
    if (Number.isFinite(length) && length > MAX_BODY_BYTES) {
      throw new ApiError(413, "payload_too_large", "Ingest payload exceeds 10 MB");
    }
    const envelope = parseOrThrow(IngestEnvelopeSchema, await readJson(req));
    const result = await ingestEnvelope(envelope, actor);
    const base = getEnv().PUBLIC_BASE_URL.replace(/\/$/, "");
    return Response.json(
      { ...result, run_url: `${base}/runs/${result.runId}` },
      { status: 201 },
    );
  } catch (error) {
    return jsonError(error);
  }
}
