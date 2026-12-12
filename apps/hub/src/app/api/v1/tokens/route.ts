import { TokenCreateSchema } from "@secure-hub/contracts";
import { getSession } from "@/lib/auth/session";
import { createApiToken, listApiTokens } from "@/lib/auth/tokens";
import { ApiError, jsonError, parseOrThrow, readJson } from "@/lib/http";

async function requireOperator() {
  const session = await getSession();
  if (!session) throw new ApiError(401, "unauthenticated", "Sign in required");
  return session;
}

export async function GET() {
  try {
    await requireOperator();
    return Response.json({ items: await listApiTokens() });
  } catch (error) {
    return jsonError(error);
  }
}

export async function POST(req: Request) {
  try {
    await requireOperator();
    const input = parseOrThrow(TokenCreateSchema, await readJson(req));
    const created = await createApiToken(input.name, input.scopes);
    return Response.json(created, { status: 201 });
  } catch (error) {
    return jsonError(error);
  }
}
