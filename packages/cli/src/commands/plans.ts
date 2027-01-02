import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson, printTable, truncate } from "../output";

interface Plan {
  id: string;
  vulnerabilityId: string;
  actionType: string;
  status: string;
  summary: string;
  owner: string | null;
}

const draft = addConnectionOptions(
  new Command("draft")
    .description("Generate and store a remediation plan draft for a vulnerability")
    .argument("<vulnerability-id>", "vulnerability id")
    .option("--json", "print JSON"),
).action(async (vulnerabilityId: string, options) => {
  const client = await getClient(options);
  const plan = await client.post<Plan>(`/api/v1/vulnerabilities/${vulnerabilityId}/remediation-plans`, {});
  if (options.json) printJson(plan);
  else console.log(`plan ${plan.id}: ${plan.actionType} — ${plan.summary}`);
});

const list = addConnectionOptions(
  new Command("list")
    .description("List remediation plans for a vulnerability")
    .argument("<vulnerability-id>", "vulnerability id")
    .option("--json", "print JSON"),
).action(async (vulnerabilityId: string, options) => {
  const client = await getClient(options);
  const result = await client.get<{ items: Plan[] }>(`/api/v1/vulnerabilities/${vulnerabilityId}/remediation-plans`);
  if (options.json) {
    printJson(result);
    return;
  }
  if (!result.items.length) {
    console.log("No remediation plans.");
    return;
  }
  printTable(
    ["ID", "Action", "Status", "Owner", "Summary"],
    result.items.map((plan) => [plan.id, plan.actionType, plan.status, plan.owner ?? "-", truncate(plan.summary, 64)]),
  );
});

const update = addConnectionOptions(
  new Command("update")
    .description("Update a remediation plan")
    .argument("<plan-id>", "plan id")
    .option("--status <status>", "proposed|accepted|in_progress|completed|rejected")
    .option("--owner <owner>", "owner")
    .option("--effort-minutes <n>", "actual effort in minutes")
    .option("--summary <summary>", "summary")
    .option("--note <note>", "note")
    .option("--json", "print JSON"),
).action(async (planId: string, options) => {
  const body: Record<string, unknown> = {};
  if (options.status) body.status = options.status;
  if (options.owner !== undefined) body.owner = options.owner;
  if (options.effortMinutes !== undefined) body.actual_effort_minutes = Number(options.effortMinutes);
  if (options.summary) body.summary = options.summary;
  if (options.note) body.note = options.note;
  const client = await getClient(options);
  const plan = await client.patch<Plan>(`/api/v1/remediation-plans/${planId}`, body);
  if (options.json) printJson(plan);
  else console.log(`plan ${plan.id}: ${plan.status}`);
});

export const plansCommand = new Command("plan")
  .description("Manage remediation plans")
  .addCommand(draft)
  .addCommand(list)
  .addCommand(update);
