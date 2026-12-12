import { z } from "zod";
import { authenticateRequest } from "@/lib/auth/api";
import { getTarget, setTargetLabels } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

const LabelsInput = z.object({
  add: z.array(z.string().min(1).max(200)).max(100).optional(),
  remove: z.array(z.string().min(1).max(200)).max(100).optional(),
});

export async function POST(req: Request, { params }: { params: Promise<{ slug: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { slug } = await params;
    const target = await getTarget(slug);
    const input = parseOrThrow(LabelsInput, await readJson(req));
    await setTargetLabels(target.id, input.add ?? [], input.remove ?? []);
    return Response.json(await getTarget(slug));
  } catch (error) {
    return jsonError(error);
  }
}
