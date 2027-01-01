import { config as loadEnv } from "dotenv";
import path from "node:path";
import { getPool } from "@/db/client";
import { backfillFeedback } from "@/lib/feedback/service";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

async function main() {
  const result = await backfillFeedback();
  if (process.argv.includes("--json")) console.log(JSON.stringify(result, null, 2));
  else console.log(`Feedback backfill: inserted ${result.inserted}, skipped ${result.skipped}`);
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
