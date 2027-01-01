import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson } from "../output";

interface VulnerabilityDetail {
  id: string;
  title: string;
  target: { slug: string };
  campaign: { slug: string };
  packet: {
    lane: string;
    rank_score: number;
    matched_rule: string;
    policy_id: string;
    policy_version: number;
    explanation: string[];
    factors: Record<string, { bucket: string; source: string; as_of?: string; detail?: string }>;
    owner: string | null;
    due_at: string | null;
    recommended_action: { type: string; summary: string };
  } | null;
  members: Array<{ id: string; tool: string; title: string; severity: string; status: string; verificationStatus: string }>;
}

const show = addConnectionOptions(
  new Command("show")
    .description("Show one vulnerability, its decision packet and member findings")
    .argument("<id>", "vulnerability id")
    .option("--json", "print JSON"),
).action(async (id: string, options) => {
  const client = await getClient(options);
  const detail = await client.get<VulnerabilityDetail & Record<string, unknown>>(`/api/v1/vulnerabilities/${id}`);
  if (options.json) {
    printJson(detail);
    return;
  }
  console.log(detail.title);
  console.log(`ID:        ${detail.id}`);
  console.log(`Target:    ${detail.target.slug}    Campaign: ${detail.campaign.slug}`);
  if (detail.packet) {
    const packet = detail.packet;
    console.log(
      `Decision:  ${packet.lane} (score ${packet.rank_score}, rule ${packet.matched_rule}, policy ${packet.policy_id} v${packet.policy_version})`,
    );
    console.log(`Owner:     ${packet.owner ?? "unassigned"}    Due: ${packet.due_at ?? "-"}`);
    console.log(`Action:    ${packet.recommended_action.summary}`);
    console.log("\nRationale:");
    for (const line of packet.explanation ?? []) console.log(`- ${line}`);
    console.log("\nFactors:");
    for (const [key, factor] of Object.entries(packet.factors)) {
      console.log(
        `- ${key}: ${factor.bucket} (source ${factor.source}${factor.as_of ? `, as of ${factor.as_of}` : ""})${factor.detail ? ` — ${factor.detail}` : ""}`,
      );
    }
  }
  console.log("\nMembers:");
  for (const member of detail.members) {
    console.log(`- ${member.id} [${member.tool}] ${member.severity} ${member.status}/${member.verificationStatus} ${member.title}`);
  }
});

const merge = addConnectionOptions(
  new Command("merge")
    .description("Merge another vulnerability into this one (audited)")
    .argument("<id>", "canonical vulnerability id")
    .argument("<other-id>", "vulnerability id to merge")
    .option("--note <note>", "merge reason")
    .option("--json", "print JSON"),
).action(async (id: string, otherId: string, options) => {
  const client = await getClient(options);
  const result = await client.post<{ canonicalId: string; merged: boolean }>(
    `/api/v1/vulnerabilities/${id}/merge`,
    { other_vulnerability_id: otherId, note: options.note },
  );
  if (options.json) printJson(result);
  else console.log(`merged ${otherId} into ${result.canonicalId}${result.merged ? "" : " (no-op)"}`);
});

const split = addConnectionOptions(
  new Command("split")
    .description("Split findings into a new vulnerability (audited)")
    .argument("<id>", "vulnerability id")
    .argument("<finding-id...>", "finding ids to move to a new vulnerability")
    .option("--note <note>", "split reason")
    .option("--json", "print JSON"),
).action(async (id: string, findingIds: string[], options) => {
  const client = await getClient(options);
  const result = await client.post<{ original_id: string; new_id: string }>(
    `/api/v1/vulnerabilities/${id}/split`,
    { finding_ids: findingIds, note: options.note },
  );
  if (options.json) printJson(result);
  else console.log(`split into new vulnerability ${result.new_id} (original ${result.original_id})`);
});

export const vulnerabilitiesCommand = new Command("vulns")
  .description("Inspect consolidated vulnerabilities")
  .addCommand(show)
  .addCommand(merge)
  .addCommand(split);
