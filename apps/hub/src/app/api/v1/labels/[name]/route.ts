import { LabelUpdateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { deleteLabel, updateLabel } from "@/lib/catalog/service";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function PATCH(req: Request, { params }: { params: Promise<{ name: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { name } = await params;
    const input = parseOrThrow(LabelUpdateSchema, await readJson(req));
    return Response.json(await updateLabel(name, input));
  } catch (error) {
    return jsonError(error);
  }
}

export async function DELETE(req: Request, { params }: { params: Promise<{ name: string }> }) {
  try {
    await authenticateRequest(req, "write");
    const { name } = await params;
    await deleteLabel(name);
    return Response.json({ ok: true });
  } catch (error) {
    return jsonError(error);
  }
}
