import { config as loadEnv } from "dotenv";
import path from "node:path";
import { getPool } from "@/db/client";
import { recomputeAllPackets } from "@/lib/decisions/packets";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

async function main() {
  const count = await recomputeAllPackets();
  if (process.argv.includes("--json")) console.log(JSON.stringify({ recomputed: count }));
  else console.log(`Recomputed ${count} decision packets`);
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
