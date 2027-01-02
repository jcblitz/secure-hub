import { readFile } from "node:fs/promises";
import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson } from "../output";
import { UsageError } from "../errors";

const show = addConnectionOptions(
  new Command("show")
    .description("Show the active decision policy and intel sync status")
    .option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.get<{ policy: Record<string, unknown>; intel_syncs: unknown[] }>("/api/v1/policy");
  if (options.json) {
    printJson(result);
    return;
  }
  const policy = result.policy as { id: string; version: number; lanes: Array<{ id: string; sla_hours: number | null }> };
  console.log(`Policy ${policy.id} v${policy.version}`);
  console.log(`Lanes: ${policy.lanes.map((lane) => lane.id).join(" -> ")}`);
  console.log(`Intel syncs: ${result.intel_syncs.length}`);
});

const set = addConnectionOptions(
  new Command("set")
    .description("Replace the decision policy from a JSON file (bumps version and recomputes packets)")
    .argument("<file>", "policy JSON file")
    .option("--json", "print JSON"),
).action(async (file: string, options) => {
  let payload: unknown;
  try {
    payload = JSON.parse(await readFile(file, "utf8"));
  } catch (error) {
    throw new UsageError(`Could not read policy JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  const client = await getClient(options);
  const result = await client.request<{ policy: { id: string; version: number }; recomputed: number }>(
    "/api/v1/policy",
    { method: "PUT", body: payload },
  );
  if (options.json) printJson(result);
  else console.log(`Policy ${result.policy.id} v${result.policy.version}; recomputed ${result.recomputed} packets`);
});

export const policyCommand = new Command("policy")
  .description("Inspect or update the decision policy")
  .addCommand(show)
  .addCommand(set);
