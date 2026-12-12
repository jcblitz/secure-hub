import { authenticateRequest } from "@/lib/auth/api";
import { buildAgentPrompt, type PromptTask } from "@/lib/findings/prompt";
import { getFinding } from "@/lib/findings/service";
import { ApiError, jsonError } from "@/lib/http";

export async function GET(req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    await authenticateRequest(req, "read");
    const { id } = await params;
    const url = new URL(req.url);
    const task = (url.searchParams.get("task") ?? "remediate") as PromptTask;
    if (task !== "remediate" && task !== "verify") {
      throw new ApiError(400, "invalid_task", "task must be remediate or verify");
    }
    const detail = await getFinding(id);
    return new Response(buildAgentPrompt(detail, task), {
      headers: {
        "content-type": "text/plain; charset=utf-8",
        "content-disposition": `inline; filename="finding-${id}-${task}.md"`,
      },
    });
  } catch (error) {
    return jsonError(error);
  }
}
