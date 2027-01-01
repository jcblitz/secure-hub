import { config as loadEnv } from "dotenv";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { DecisionPolicySchema, type DecisionPolicy, type FactorKey } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { decisionPackets, feedbackEvents } from "@/db/schema";
import { evaluateCandidatePolicy, outcomeFromKinds, type EvaluationDatasetItem } from "@/lib/decisions/evaluate";

loadEnv({ path: path.resolve(process.cwd(), ".env.local") });
loadEnv({ path: path.resolve(process.cwd(), ".env") });
loadEnv({ path: path.resolve(process.cwd(), "../../.env") });

function argValue(name: string): string | undefined {
  const index = process.argv.indexOf(name);
  return index >= 0 ? process.argv[index + 1] : undefined;
}

async function loadDataset(snapshotPath?: string): Promise<EvaluationDatasetItem[]> {
  if (snapshotPath) {
    const parsed = JSON.parse(await readFile(snapshotPath, "utf8")) as EvaluationDatasetItem[];
    return Array.isArray(parsed) ? parsed : [];
  }
  const db = getDb();
  const packets = await db.select().from(decisionPackets);
  const feedback = await db.select({ vulnerabilityId: feedbackEvents.vulnerabilityId, kind: feedbackEvents.kind }).from(feedbackEvents);
  const kindsByVuln = new Map<string, string[]>();
  for (const row of feedback) {
    if (!row.vulnerabilityId) continue;
    const list = kindsByVuln.get(row.vulnerabilityId) ?? [];
    list.push(row.kind);
    kindsByVuln.set(row.vulnerabilityId, list);
  }
  return packets.map((packet) => {
    const factors = (packet.factors ?? {}) as Record<string, { bucket?: string }>;
    const buckets: Partial<Record<FactorKey, string>> = {};
    for (const [key, value] of Object.entries(factors)) {
      if (value && typeof value.bucket === "string") buckets[key as FactorKey] = value.bucket;
    }
    return {
      vulnerability_id: packet.vulnerabilityId,
      current_lane: packet.lane,
      current_rank_score: packet.rankScore,
      buckets,
      outcome: outcomeFromKinds(kindsByVuln.get(packet.vulnerabilityId) ?? []),
    };
  });
}

async function main() {
  const candidatePath =
    argValue("--candidate") ??
    process.argv.slice(2).find((arg) => !arg.startsWith("--"));
  if (!candidatePath) {
    throw new Error("Usage: evaluate-policy --candidate <policy.json> [--snapshot <dataset.json>] [--json]");
  }
  const candidateRaw = JSON.parse(await readFile(candidatePath, "utf8"));
  const candidate = DecisionPolicySchema.parse(candidateRaw) as DecisionPolicy;
  const dataset = await loadDataset(argValue("--snapshot"));
  const result = evaluateCandidatePolicy(dataset, candidate);
  if (process.argv.includes("--json")) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log(`Evaluated ${result.total} vulnerabilities against policy ${candidate.id} v${candidate.version}`);
    console.log(`Lane distribution: ${JSON.stringify(result.lane_distribution)}`);
    console.log(`Changed lanes: ${result.changed_count}`);
    console.log(`Top-K overlap: ${(result.top_k_overlap * 100).toFixed(1)}%`);
    console.log(`Verified above false positive: ${result.verified_above_false_positive_rate ?? "n/a"}`);
    if (result.changed_examples.length) {
      console.log("Changed examples:");
      for (const example of result.changed_examples.slice(0, 10)) {
        console.log(`- ${example.vulnerability_id}: ${example.from_lane} -> ${example.to_lane}`);
      }
    }
  }
}

main()
  .catch((error) => {
    console.error(error instanceof Error ? error.message : error);
    process.exitCode = 1;
  })
  .finally(async () => {
    await getPool().end().catch(() => undefined);
  });
