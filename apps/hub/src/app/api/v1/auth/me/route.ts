import { getSession } from "@/lib/auth/session";
import { ApiError, jsonError } from "@/lib/http";

export async function GET() {
  try {
    const session = await getSession();
    if (!session) throw new ApiError(401, "unauthenticated", "Sign in required");
    return Response.json({ user: session });
  } catch (error) {
    return jsonError(error);
  }
}
