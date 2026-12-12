import { eq } from "drizzle-orm";
import type { ApiScope } from "@secure-hub/contracts";
import { sha256Hex } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { apiTokens } from "@/db/schema";
import { getEnv } from "@/lib/env";
import { ApiError } from "@/lib/http";
import { getSession } from "./session";
import { findActiveTokenByHash } from "./tokens";

export interface Actor {
  type: "user" | "token" | "system";
  id?: string;
  label: string;
  scopes: ApiScope[];
}

const ALL_SCOPES: ApiScope[] = ["read", "ingest", "write"];

function assertSameOrigin(req: Request): void {
  const origin = req.headers.get("origin");
  if (!origin) return;
  const allowed = new Set<string>();
  try {
    allowed.add(new URL(req.url).origin);
  } catch {
    // ignore malformed request URL
  }
  try {
    allowed.add(new URL(getEnv().PUBLIC_BASE_URL).origin);
  } catch {
    // ignore malformed configured URL
  }
  if (!allowed.has(origin)) {
    throw new ApiError(403, "origin_mismatch", "Cross-origin request refused");
  }
}

export async function authenticateRequest(req: Request, required: ApiScope = "read"): Promise<Actor> {
  const header = req.headers.get("authorization");
  if (header?.toLowerCase().startsWith("bearer ")) {
    const token = header.slice(7).trim();
    if (!token) throw new ApiError(401, "invalid_token", "Missing bearer token");
    const row = await findActiveTokenByHash(sha256Hex(token));
    if (!row) throw new ApiError(401, "invalid_token", "Invalid or revoked API token");
    if (!row.scopes.includes(required)) {
      throw new ApiError(403, "insufficient_scope", `API token lacks the "${required}" scope`);
    }
    void getDb()
      .update(apiTokens)
      .set({ lastUsedAt: new Date() })
      .where(eq(apiTokens.id, row.id))
      .catch(() => undefined);
    return { type: "token", id: row.id, label: row.name, scopes: row.scopes };
  }

  const session = await getSession();
  if (!session) throw new ApiError(401, "unauthenticated", "Sign in or provide an API token");
  if (req.method !== "GET" && req.method !== "HEAD") assertSameOrigin(req);
  return { type: "user", id: session.id, label: session.email, scopes: ALL_SCOPES };
}
