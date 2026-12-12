import { z } from "zod";
import { IngestEnvelopeSchema } from "@secure-hub/contracts";

export const dynamic = "force-static";

/**
 * Public JSON Schema for the canonical ingest envelope, so tool authors can
 * generate clients or validate output before they have a hub token.
 */
export function GET() {
  return Response.json(z.toJSONSchema(IngestEnvelopeSchema, { io: "input" }));
}
