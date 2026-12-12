import { randomBytes } from "node:crypto";
import { and, desc, eq, isNull } from "drizzle-orm";
import type { ApiScope } from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { apiTokens } from "@/db/schema";
import { sha256Hex } from "@secure-hub/contracts";

export const TOKEN_PREFIX = "shk_";

export interface CreatedToken {
  id: string;
  token: string;
  prefix: string;
  name: string;
  scopes: ApiScope[];
}

export async function createApiToken(name: string, scopes: ApiScope[]): Promise<CreatedToken> {
  const db = getDb();
  const value = `${TOKEN_PREFIX}${randomBytes(32).toString("base64url")}`;
  const id = crypto.randomUUID();
  const prefix = value.slice(0, 12);
  const tokenHash = sha256Hex(value);
  await db.insert(apiTokens).values({
    id,
    name,
    prefix,
    tokenHash,
    scopes,
  });
  return { id, token: value, prefix, name, scopes };
}

export async function listApiTokens() {
  const db = getDb();
  return db
    .select({
      id: apiTokens.id,
      name: apiTokens.name,
      prefix: apiTokens.prefix,
      scopes: apiTokens.scopes,
      createdAt: apiTokens.createdAt,
      lastUsedAt: apiTokens.lastUsedAt,
      revokedAt: apiTokens.revokedAt,
    })
    .from(apiTokens)
    .orderBy(desc(apiTokens.createdAt));
}

export async function revokeApiToken(id: string): Promise<boolean> {
  const db = getDb();
  const rows = await db
    .update(apiTokens)
    .set({ revokedAt: new Date() })
    .where(and(eq(apiTokens.id, id), isNull(apiTokens.revokedAt)))
    .returning({ id: apiTokens.id });
  return rows.length > 0;
}

export async function findActiveTokenByHash(tokenHash: string) {
  const db = getDb();
  const rows = await db
    .select()
    .from(apiTokens)
    .where(and(eq(apiTokens.tokenHash, tokenHash), isNull(apiTokens.revokedAt)))
    .limit(1);
  return rows[0] ?? null;
}
