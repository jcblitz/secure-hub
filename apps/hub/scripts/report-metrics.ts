import { config as loadEnv } from "dotenv";
import path from "node:path";
import { getPool } from "@/db/client";
import { getBaselineMetrics } from "@/lib/metrics/service";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

async function main() {
  const metrics = await getBaselineMetrics();
  const asJson = process.argv.includes("--json");
  if (asJson) console.log(JSON.stringify(metrics, null, 2));
  else {
    console.log(`Findings: ${metrics.findings_total} (detected ${metrics.detected_findings})`);
    console.log(`Vulnerabilities: ${metrics.vulnerabilities_total}`);
    console.log(`Raw/unique ratio: ${metrics.raw_to_unique_ratio ?? "n/a"}`);
    console.log(`Links: suggested ${metrics.link_suggestions.suggested}, accepted ${metrics.link_suggestions.accepted}, dismissed ${metrics.link_suggestions.dismissed}`);
    console.log(`Reopened events: ${metrics.reopened_events}`);
  }
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
