import { config as loadEnv } from "dotenv";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { getPool } from "@/db/client";
import { recomputeAfterIntelSync, syncEpss, syncKev } from "@/lib/intel/service";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

function argValue(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

async function main() {
  const args = process.argv.slice(2);
  const offline = args.includes("--offline");
  const scriptDir = path.dirname(fileURLToPath(import.meta.url));
  const fixture = (name: string) => path.resolve(scriptDir, "../../../fixtures/intel", name);
  const kevFile = argValue("--kev-file") ?? (offline ? fixture("kev-sample.json") : undefined);
  const epssFile = argValue("--epss-file") ?? (offline ? fixture("epss-sample.csv") : undefined);
  const results = [];
  if (!args.includes("--skip-kev")) results.push(await syncKev({ file: kevFile }));
  if (!args.includes("--skip-epss")) results.push(await syncEpss({ file: epssFile }));
  const recomputed = await recomputeAfterIntelSync();
  const output = { results, recomputed_vulnerabilities: recomputed };
  if (args.includes("--json")) console.log(JSON.stringify(output, null, 2));
  else {
    for (const result of results) {
      console.log(
        result.error
          ? `${result.source}: FAILED ${result.error}`
          : `${result.source}: ${result.records} records, as of ${result.as_of_date ?? "unknown"}`,
      );
    }
    console.log(`Recomputed ${recomputed} decision packets`);
  }
  if (results.some((result) => result.error)) process.exitCode = 1;
}

main()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
