import { drizzle, type NodePgDatabase } from "drizzle-orm/node-postgres";
import { Pool } from "pg";
import { getEnv } from "@/lib/env";
import * as schema from "./schema";

type Db = NodePgDatabase<typeof schema>;

const globalForDb = globalThis as unknown as {
  __secureHubPool?: Pool;
  __secureHubDb?: Db;
};

export function getPool(): Pool {
  if (globalForDb.__secureHubPool) return globalForDb.__secureHubPool;
  const pool = new Pool({
    connectionString: getEnv().DATABASE_URL,
    max: 10,
    idleTimeoutMillis: 30_000,
    connectionTimeoutMillis: 10_000,
  });
  globalForDb.__secureHubPool = pool;
  return pool;
}

export function getDb(): Db {
  if (globalForDb.__secureHubDb) return globalForDb.__secureHubDb;
  const db = drizzle(getPool(), { schema });
  globalForDb.__secureHubDb = db;
  return db;
}

export { schema };
