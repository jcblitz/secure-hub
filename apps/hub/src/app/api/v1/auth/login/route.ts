import { NextResponse } from "next/server";
import { eq } from "drizzle-orm";
import { LoginSchema } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { users } from "@/db/schema";
import { verifyPassword } from "@/lib/auth/password";
import { SESSION_COOKIE, createSessionToken, sessionCookieOptions } from "@/lib/auth/session";
import { ApiError, jsonError, parseOrThrow, readJson } from "@/lib/http";

export async function POST(req: Request) {
  try {
    const input = parseOrThrow(LoginSchema, await readJson(req));
    const db = getDb();
    const rows = await db.select().from(users).where(eq(users.email, input.email)).limit(1);
    const user = rows[0];
    if (!user || !(await verifyPassword(input.password, user.passwordHash))) {
      throw new ApiError(401, "invalid_credentials", "Invalid email or password");
    }
    const token = await createSessionToken({ id: user.id, email: user.email });
    const response = NextResponse.json({ user: { id: user.id, email: user.email } });
    response.cookies.set(SESSION_COOKIE, token, sessionCookieOptions());
    return response;
  } catch (error) {
    return jsonError(error);
  }
}
