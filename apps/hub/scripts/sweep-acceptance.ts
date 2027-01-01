import { config as loadEnv } from "dotenv";
import path from "node:path";
import { getPool } from "@/db/client";
import { expireRiskAcceptances } from "@/lib/decisions/sweep";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

async function main() {
  const result = await expireRiskAcceptances();
  if (process.argv.includes("--json")) console.log(JSON.stringify(result, null, 2));
  else console.log(`Expired ${result.expired} risk acceptances`);
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
