import { NoteCreateSchema } from "@secure-hub/contracts";
import { authenticateRequest } from "@/lib/auth/api";
import { addNote } from "@/lib/findings/service";
import { agentContext } from "@/lib/findings/prompt";
import { jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const actor = await authenticateRequest(req, "write");
    const { id } = await params;
    const input = parseOrThrow(NoteCreateSchema, await readJson(req));
    const detail = await addNote(id, actor, input.note);
    return Response.json({ ...detail, agent: agentContext(detail) });
  } catch (error) {
    return jsonError(error);
  }
}
