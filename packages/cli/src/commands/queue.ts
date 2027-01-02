import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson, printTable, truncate } from "../output";

interface QueueItem {
  id: string;
  title: string;
  severity: string;
  target: { slug: string; owner?: string | null };
  memberCount: number;
  packet: {
    lane: string;
    rank_score: number;
    owner: string | null;
    due_at: string | null;
    recommended_action: { type: string; summary: string };
    explanation: string[];
  };
}

interface QueueResponse {
  items: QueueItem[];
  total: number;
  page: number;
  pageSize: number;
  policy: { id: string; version: number };
}

export const queueCommand = addConnectionOptions(
  new Command("queue")
    .description("List prioritized vulnerabilities by decision lane")
    .option("--campaign <slug>", "campaign (default main)")
    .option("--target <slug>", "filter by target")
    .option("--label <label...>", "filter by target label")
    .option("--lane <lane...>", "filter by lane")
    .option("--owner <owner>", "filter by owner")
    .option("--criticality <level>", "filter by effective criticality")
    .option("--environment <env>", "filter by effective environment")
    .option("--include-accepted", "include accept lane")
    .option("--page <n>", "page number")
    .option("--page-size <n>", "page size")
    .option("--json", "print JSON"),
).action(async (options) => {
  const params = new URLSearchParams();
  if (options.campaign) params.set("campaign", options.campaign);
  if (options.target) params.set("target", options.target);
  for (const label of options.label ?? []) params.append("label", label);
  for (const lane of options.lane ?? []) params.append("lane", lane);
  if (options.owner) params.set("owner", options.owner);
  if (options.criticality) params.set("criticality", options.criticality);
  if (options.environment) params.set("environment", options.environment);
  if (options.includeAccepted) params.set("include_accept", "true");
  if (options.page) params.set("page", options.page);
  if (options.pageSize) params.set("page_size", options.pageSize);
  const client = await getClient(options);
  const result = await client.get<QueueResponse>(`/api/v1/queue?${params.toString()}`);
  if (options.json) {
    printJson(result);
    return;
  }
  if (!result.items.length) {
    console.log("Queue is empty for these filters.");
    return;
  }
  printTable(
    ["Lane", "Score", "Severity", "Vulnerability", "Target", "Owner", "Due", "Action", "ID"],
    result.items.map((item) => [
      item.packet.lane,
      String(item.packet.rank_score),
      item.severity,
      truncate(item.title, 52),
      item.target.slug,
      item.packet.owner ?? item.target.owner ?? "-",
      item.packet.due_at ? item.packet.due_at.slice(0, 10) : "-",
      truncate(item.packet.recommended_action.summary, 48),
      item.id,
    ]),
  );
  console.log(
    `\n${result.items.length} of ${result.total} vulnerabilities (page ${result.page}, policy ${result.policy.id} v${result.policy.version})`,
  );
});
