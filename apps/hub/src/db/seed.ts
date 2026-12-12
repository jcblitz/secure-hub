import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { eq } from "drizzle-orm";
import { config as loadEnv } from "dotenv";
import { getDb, getPool } from "@/db/client";
import { campaigns, users } from "@/db/schema";
import { hashPassword } from "@/lib/auth/password";
import { getEnv } from "@/lib/env";

loadEnv({ path: ".env.local" });
loadEnv();

export async function seedBase(): Promise<void> {
  const db = getDb();
  const env = getEnv();

  const existingUsers = await db.select().from(users).limit(1);
  if (!existingUsers.length) {
    if (!env.ADMIN_EMAIL || !env.ADMIN_PASSWORD) {
      throw new Error("Set ADMIN_EMAIL and ADMIN_PASSWORD to create the operator account");
    }
    await db.insert(users).values({
      id: randomUUID(),
      email: env.ADMIN_EMAIL,
      passwordHash: await hashPassword(env.ADMIN_PASSWORD),
    });
    console.log(`operator created: ${env.ADMIN_EMAIL}`);
  } else {
    console.log(`operator exists: ${existingUsers[0]!.email}`);
  }

  const main = await db.select().from(campaigns).where(eq(campaigns.slug, "main")).limit(1);
  if (!main.length) {
    await db.insert(campaigns).values({
      id: randomUUID(),
      slug: "main",
      name: "main",
      description: "Default campaign",
      isDefault: true,
    });
    console.log("campaign created: main");
  } else {
    if (!main[0]!.isDefault) {
      await db.update(campaigns).set({ isDefault: true }).where(eq(campaigns.id, main[0]!.id));
    }
    console.log("campaign exists: main");
  }
}

async function main() {
  try {
    await seedBase();
  } finally {
    await getPool().end();
  }
}

const isDirectRun =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
  main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}
