import { Command } from "commander";
import { getClient } from "../client";
import { saveConfig, configPath } from "../config";
import { addConnectionOptions } from "../options";
import { printJson, printTable } from "../output";

interface TargetRow {
  slug: string;
  name: string;
  kind: string;
  labels: Array<{ name: string }>;
  stats: { total: number; open: number; critical: number; notDetected: number };
}

const login = new Command("login")
  .description("Save the hub URL and API token for future commands")
  .requiredOption("--url <url>", "secure-hub base URL")
  .requiredOption("--token <token>", "API token with read/ingest/write scopes")
  .option("--check", "verify the credentials before saving")
  .action(async (options) => {
    if (options.check) {
      const client = await getClient({ url: options.url, token: options.token });
      await client.get("/api/v1/health");
      await client.get("/api/v1/findings?page_size=1");
    }
    const file = await saveConfig({ url: options.url.replace(/\/$/, ""), token: options.token });
    console.log(`saved hub configuration to ${file}`);
  });

const status = addConnectionOptions(
  new Command("status").description("Check hub connectivity and credentials"),
).action(async (options) => {
  const client = await getClient(options);
  const health = await client.get<{ ok?: boolean }>("/api/v1/health");
  const findings = await client.get<{ total?: number }>("/api/v1/findings?page_size=1&campaign=main");
  console.log(`hub: ${client.baseUrlValue}`);
  console.log(`health: ${health.ok ? "ok" : "unknown"}`);
  console.log(`authenticated: yes (${findings.total ?? 0} main-campaign findings visible)`);
  console.log(`config: ${configPath()}`);
});

const targets = new Command("targets").description("Manage targets");

const targetsList = addConnectionOptions(
  new Command("list").description("List targets").option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.get<{ items: TargetRow[] }>("/api/v1/targets");
  if (options.json) {
    printJson(result);
    return;
  }
  printTable(
    ["Slug", "Name", "Kind", "Labels", "Total", "Open", "Critical"],
    result.items.map((target) => [
      target.slug,
      target.name,
      target.kind,
      target.labels.map((label) => label.name).join(", "),
      String(target.stats.total),
      String(target.stats.open),
      String(target.stats.critical),
    ]),
  );
});

const targetsCreate = addConnectionOptions(
  new Command("create")
    .description("Create a target")
    .requiredOption("--slug <slug>", "target slug")
    .option("--name <name>", "display name")
    .option("--kind <kind>", "repo|web|api|host|network|mobile|other", "other")
    .option("--external-ref <ref>", "repository URL or base URL")
    .option("--label <label...>", "labels to attach")
    .option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.post("/api/v1/targets", {
    slug: options.slug,
    name: options.name ?? options.slug,
    kind: options.kind,
    external_ref: options.externalRef,
    labels: options.label ?? [],
  });
  if (options.json) printJson(result);
  else console.log(`target ${options.slug} created`);
});

targets.addCommand(targetsList).addCommand(targetsCreate);

const campaigns = new Command("campaigns").description("Manage campaigns");

const campaignsList = addConnectionOptions(
  new Command("list").description("List campaigns").option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.get<{
    items: Array<{ slug: string; name: string; isDefault: boolean; stats: { targets: number; total: number; open: number } }>;
  }>("/api/v1/campaigns");
  if (options.json) {
    printJson(result);
    return;
  }
  printTable(
    ["Slug", "Name", "Default", "Targets", "Findings", "Open"],
    result.items.map((campaign) => [
      campaign.slug,
      campaign.name,
      campaign.isDefault ? "yes" : "",
      String(campaign.stats.targets),
      String(campaign.stats.total),
      String(campaign.stats.open),
    ]),
  );
});

const campaignsCreate = addConnectionOptions(
  new Command("create")
    .description("Create a campaign")
    .requiredOption("--slug <slug>", "campaign slug (branch-like key)")
    .option("--name <name>", "display name")
    .option("--description <text>", "description")
    .option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.post("/api/v1/campaigns", {
    slug: options.slug,
    name: options.name ?? options.slug,
    description: options.description,
  });
  if (options.json) printJson(result);
  else console.log(`campaign ${options.slug} created`);
});

campaigns.addCommand(campaignsList).addCommand(campaignsCreate);

const labels = new Command("labels").description("Manage labels");

const labelsList = addConnectionOptions(
  new Command("list").description("List labels").option("--json", "print JSON"),
).action(async (options) => {
  const client = await getClient(options);
  const result = await client.get<{ items: Array<{ name: string; targetCount: number; findingCount: number }> }>(
    "/api/v1/labels",
  );
  if (options.json) {
    printJson(result);
    return;
  }
  printTable(
    ["Label", "Targets", "Findings"],
    result.items.map((label) => [label.name, String(label.targetCount), String(label.findingCount)]),
  );
});

const labelsCreate = addConnectionOptions(
  new Command("create")
    .description("Create a label")
    .argument("<name>", "label name (e.g. owner:platform)")
    .option("--json", "print JSON"),
).action(async (name: string, options) => {
  const client = await getClient(options);
  const result = await client.post("/api/v1/labels", { name });
  if (options.json) printJson(result);
  else console.log(`label ${name} created`);
});

labels.addCommand(labelsList).addCommand(labelsCreate);

export const loginCommand = login;
export const statusCommand = status;
export const targetsCommand = targets;
export const campaignsCommand = campaigns;
export const labelsCommand = labels;
