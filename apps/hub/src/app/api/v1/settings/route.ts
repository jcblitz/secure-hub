import { z } from "zod";
import { getSession } from "@/lib/auth/session";
import { getRuntimeSettings, setSetting } from "@/lib/catalog/service";
import { ApiError, jsonError, parseOrThrow, readJson } from "@/lib/http";

async function requireOperator() {
  const session = await getSession();
  if (!session) throw new ApiError(401, "unauthenticated", "Sign in required");
  return session;
}

const SettingsInput = z.object({
  artex_base_url: z.string().max(2000).nullable().optional(),
});

export async function GET() {
  try {
    await requireOperator();
    return Response.json(await getRuntimeSettings());
  } catch (error) {
    return jsonError(error);
  }
}

export async function PATCH(req: Request) {
  try {
    await requireOperator();
    const input = parseOrThrow(SettingsInput, await readJson(req));
    if (input.artex_base_url !== undefined) {
      await setSetting("artex_base_url", input.artex_base_url ?? "");
    }
    return Response.json(await getRuntimeSettings());
  } catch (error) {
    return jsonError(error);
  }
}
