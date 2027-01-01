import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson, printTable, truncate } from "../output";

interface ClusterSummary {
  id: string;
  title: string;
  target: string;
  campaign: string;
  vulnerability_count: number;
  weakness_cwe: string | null;
  owner: string | null;
}

interface Suggestion {
  title: string;
  target: string;
  campaign: string;
  vulnerability_ids: string[];
  reason: string;
}

const list = addConnectionOptions(
  new Command("list")
    .description("List root-cause clusters and deterministic suggestions")
    .option("--target <slug>", "filter by target")
    .option("--campaign <slug>", "filter by campaign")
    .option("--json", "print JSON"),
).action(async (options) => {
  const params = new URLSearchParams();
  if (options.target) params.set("target", options.target);
  if (options.campaign) params.set("campaign", options.campaign);
  const client = await getClient(options);
  const result = await client.get<{ items: ClusterSummary[]; suggestions: Suggestion[] }>(
    `/api/v1/clusters?${params.toString()}`,
  );
  if (options.json) {
    printJson(result);
    return;
  }
  if (result.items.length) {
    printTable(
      ["ID", "Title", "Target", "Campaign", "Vulns", "Owner"],
      result.items.map((item) => [
        item.id,
        truncate(item.title, 48),
        item.target,
        item.campaign,
        String(item.vulnerability_count),
        item.owner ?? "-",
      ]),
    );
  } else {
    console.log("No clusters.");
  }
  if (result.suggestions.length) {
    console.log("\nSuggestions:");
    for (const suggestion of result.suggestions) {
      console.log(`- ${suggestion.title} (${suggestion.target}/${suggestion.campaign}): ${suggestion.vulnerability_ids.length} vulns — ${suggestion.reason}`);
    }
  }
});

const show = addConnectionOptions(
  new Command("show")
    .description("Show one cluster and its vulnerabilities")
    .argument("<id>", "cluster id")
    .option("--json", "print JSON"),
).action(async (id: string, options) => {
  const client = await getClient(options);
  const cluster = await client.get<Record<string, unknown>>(`/api/v1/clusters/${id}`);
  if (options.json) printJson(cluster);
  else {
    console.log(`${cluster.title as string} (${cluster.id as string})`);
    console.log(`Weakness: ${(cluster.weakness_cwe as string | null) ?? "-"} · Owner: ${(cluster.owner as string | null) ?? "-"}`);
    const members = (cluster.vulnerabilities as Array<{ id: string; title: string; lane: string | null }>) ?? [];
    for (const member of members) console.log(`- ${member.id} [${member.lane ?? "no lane"}] ${member.title}`);
  }
});

const add = addConnectionOptions(
  new Command("add")
    .description("Create a root-cause cluster and optionally add vulnerabilities")
    .argument("<title>", "cluster title")
    .requiredOption("--target <slug>", "target slug")
    .option("--campaign <slug>", "campaign slug", "main")
    .option("--vuln <id...>", "vulnerability ids to add")
    .option("--cwe <cwe>", "weakness CWE")
    .option("--owner <owner>", "cluster owner")
    .option("--json", "print JSON"),
).action(async (title: string, options) => {
  const client = await getClient(options);
  const created = await client.post<{ id: string }>("/api/v1/clusters", {
    target: options.target,
    campaign: options.campaign,
    title,
    weakness_cwe: options.cwe,
    owner: options.owner,
  });
  let result: unknown = created;
  if (options.vuln?.length) {
    result = await client.post(`/api/v1/clusters/${created.id}/vulnerabilities`, {
      vulnerability_ids: options.vuln,
    });
  }
  if (options.json) printJson(result);
  else console.log(`cluster ${created.id} created${options.vuln?.length ? ` with ${options.vuln.length} vulnerabilities` : ""}`);
});

const plans = addConnectionOptions(
  new Command("plans")
    .description("Batch-draft remediation plans for cluster members")
    .argument("<id>", "cluster id")
    .option("--json", "print JSON"),
).action(async (id: string, options) => {
  const client = await getClient(options);
  const result = await client.post<{ created: string[]; skipped: string[] }>(`/api/v1/clusters/${id}/plans`, {});
  if (options.json) printJson(result);
  else console.log(`created ${result.created.length} plans, skipped ${result.skipped.length}`);
});

export const clustersCommand = new Command("clusters")
  .description("Manage root-cause clusters")
  .addCommand(list)
  .addCommand(show)
  .addCommand(add)
  .addCommand(plans);
