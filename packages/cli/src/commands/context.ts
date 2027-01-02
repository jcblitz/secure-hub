import { readFile } from "node:fs/promises";
import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson } from "../output";
import { UsageError } from "../errors";

const set = addConnectionOptions(
  new Command("set")
    .description("Set validated exposure/reachability context for a vulnerability")
    .argument("<vulnerability-id>", "vulnerability id")
    .option("--exposure <level>", "internet|authenticated|internal|privileged|unknown")
    .option("--reachability <state>", "reachable|unreachable|unknown")
    .option("--environment <env>", "prod|staging|dev|test|unknown")
    .option("--dependency-scope <scope>", "runtime|dev|test|unknown")
    .option("--method <method>", "manual|import|lockfile|call_graph|runtime_agent|tool|other", "manual")
    .option("--source <source>", "context source label", "manual")
    .option("--confidence <level>", "high|medium|low|unknown", "unknown")
    .option("--note <note>", "context note")
    .option("--json", "print JSON"),
).action(async (vulnerabilityId: string, options) => {
  const body: Record<string, unknown> = {
    method: options.method,
    source: options.source,
    confidence: options.confidence,
  };
  if (options.exposure) body.exposure = options.exposure;
  if (options.reachability) body.reachability = options.reachability;
  if (options.environment) body.environment = options.environment;
  if (options.dependencyScope) body.dependency_scope = options.dependencyScope;
  if (options.note) body.note = options.note;
  if (
    !options.exposure &&
    !options.reachability &&
    !options.environment &&
    !options.dependencyScope &&
    !options.note
  ) {
    throw new UsageError("Provide at least one context field (--exposure, --reachability, --environment, --dependency-scope or --note)");
  }
  const client = await getClient(options);
  const result = await client.put<{ context: unknown; packet?: { lane?: string } }>(
    `/api/v1/vulnerabilities/${vulnerabilityId}/context`,
    body,
  );
  if (options.json) printJson(result);
  else console.log(`context updated for ${vulnerabilityId}${result.packet?.lane ? `; lane ${result.packet.lane}` : ""}`);
});

const importCommand = addConnectionOptions(
  new Command("import")
    .description("Import context items from a JSON file (array of {vulnerability_id, ...context})")
    .argument("<file>", "context JSON file")
    .option("--json", "print JSON"),
).action(async (file: string, options) => {
  let items: unknown;
  try {
    items = JSON.parse(await readFile(file, "utf8"));
  } catch (error) {
    throw new UsageError(`Could not read context JSON: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!Array.isArray(items)) throw new UsageError("Context file must contain a JSON array");
  const client = await getClient(options);
  const results: unknown[] = [];
  for (const raw of items) {
    if (!raw || typeof raw !== "object" || typeof (raw as Record<string, unknown>).vulnerability_id !== "string") {
      throw new UsageError("Each context item requires vulnerability_id");
    }
    const { vulnerability_id, ...body } = raw as Record<string, unknown>;
    results.push({
      vulnerability_id,
      ...(await client.put<Record<string, unknown>>(`/api/v1/vulnerabilities/${vulnerability_id as string}/context`, body)),
    });
  }
  if (options.json) printJson(results);
  else console.log(`updated context for ${results.length} vulnerabilities`);
});

export const contextCommand = new Command("context")
  .description("Manage vulnerability exposure/reachability context")
  .addCommand(set)
  .addCommand(importCommand);
