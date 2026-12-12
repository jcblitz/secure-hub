import { getSession } from "@/lib/auth/session";
import { revokeApiToken } from "@/lib/auth/tokens";
import { ApiError, jsonError } from "@/lib/http";

export async function DELETE(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  try {
    const session = await getSession();
    if (!session) throw new ApiError(401, "unauthenticated", "Sign in required");
    const { id } = await params;
    const revoked = await revokeApiToken(id);
    if (!revoked) throw new ApiError(404, "token_not_found", "Active token not found");
    return Response.json({ ok: true });
  } catch (error) {
    return jsonError(error);
  }
}
