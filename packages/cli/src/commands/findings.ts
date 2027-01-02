import { Command } from "commander";
import { FINDING_STATUSES, isFindingStatus } from "@secure-hub/contracts";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { UsageError } from "../errors";
import { printJson, printTable, truncate } from "../output";

interface FindingListItem {
  id: string;
  title: string;
  severity: string;
  status: string;
  verificationStatus: string;
  detectionState: string;
  tool: string;
  target: { slug: string };
  campaign: { slug: string };
  lastSeenAt: string | null;
}

interface FindingListResponse {
  items: FindingListItem[];
  total: number;
  page: number;
  pageSize: number;
}

interface FindingDetail extends FindingListItem {
  description: string;
  rootCause: string | null;
  location: unknown;
  sourceFingerprint: string | null;
  verificationPlan?: string;
  agent?: { verification_plan?: string; acceptance_criteria?: string };
  vulnerability?: { id: string; title: string } | null;
  decision?: {
    lane: string;
    rank_score: number;
    matched_rule: string;
    explanation: string[];
    recommended_action: { summary: string };
  } | null;
}

function locationText(location: unknown): string {
  if (!location || typeof location !== "object") return "";
  const record = location as Record<string, unknown>;
  if (typeof record.file === "string") {
    return `${record.file}${typeof record.line === "number" ? `:${record.line}` : ""}`;
  }
  if (typeof record.url === "string") return record.url;
  if (typeof record.asset === "string") return record.asset;
  return "";
}

const list = addConnectionOptions(
  new Command("list")
    .description("List findings")
    .option("--target <slug>", "filter by target")
    .option("--campaign <slug>", "filter by campaign (default main)")
    .option("--label <label...>", "filter by target label")
    .option("--status <status>", `one of ${FINDING_STATUSES.join(", ")}`)
    .option("--verification <status>", "not_assessed|unverified|verified|blocked|failed")
    .option("--severity <severity>", "critical|high|medium|low|info|unscored")
    .option("--tool <tool>", "filter by source tool")
    .option("--q <query>", "search title, description, category or target")
    .option("--detection <state>", "detected|not_detected")
    .option("--has-links", "only findings with duplicate links")
    .option("--sort <sort>", "severity|last_seen|first_seen|title", "severity")
    .option("--page <n>", "page number")
    .option("--page-size <n>", "page size (max 200)")
    .option("--json", "print JSON"),
).action(async (options) => {
  const params = new URLSearchParams();
  if (options.target) params.set("target", options.target);
  if (options.campaign) params.set("campaign", options.campaign);
  for (const label of options.label ?? []) params.append("label", label);
  if (options.status) params.set("status", options.status);
  if (options.verification) params.set("verification", options.verification);
  if (options.severity) params.set("severity", options.severity);
  if (options.tool) params.set("tool", options.tool);
  if (options.q) params.set("q", options.q);
  if (options.detection) params.set("detection", options.detection);
  if (options.hasLinks) params.set("has_links", "true");
  if (options.sort) params.set("sort", options.sort);
  if (options.page) params.set("page", options.page);
  if (options.pageSize) params.set("page_size", options.pageSize);

  const client = await getClient(options);
  const result = await client.get<FindingListResponse>(`/api/v1/findings?${params.toString()}`);
  if (options.json) {
    printJson(result);
    return;
  }
  if (!result.items.length) {
    console.log("No findings match these filters.");
    return;
  }
  printTable(
    ["Severity", "Status", "Verification", "Title", "Target", "Campaign", "ID"],
    result.items.map((finding) => [
      finding.severity,
      finding.status,
      finding.verificationStatus === "not_assessed" ? "not assessed" : finding.verificationStatus,
      truncate(finding.title, 60),
      finding.target.slug,
      finding.campaign.slug,
      finding.id,
    ]),
  );
  console.log(`\n${result.items.length} of ${result.total} findings (page ${result.page})`);
});

const show = addConnectionOptions(
  new Command("show")
    .description("Show one finding as JSON or a readable summary")
    .argument("<id>", "finding id")
    .option("--json", "print JSON"),
).action(async (id: string, options) => {
  const client = await getClient(options);
  const finding = await client.get<FindingDetail & Record<string, unknown>>(`/api/v1/findings/${id}`);
  if (options.json) {
    printJson(finding);
    return;
  }
  const location = locationText(finding.location);
  console.log(`${String(finding.severity).toUpperCase()}  ${finding.title}`);
  console.log(`ID:           ${finding.id}`);
  console.log(`Target:       ${finding.target.slug}    Campaign: ${finding.campaign.slug}`);
  console.log(
    `Status:       ${finding.status}    Verification: ${finding.verificationStatus}    Detection: ${finding.detectionState}`,
  );
  console.log(`Tool:         ${finding.tool}`);
  if (location) console.log(`Location:     ${location}`);
  if (finding.sourceFingerprint) console.log(`Fingerprint:  ${finding.sourceFingerprint}`);
  if (finding.vulnerability) console.log(`Vulnerability: ${finding.vulnerability.id}`);
  if (finding.decision) {
    console.log(
      `Decision:     ${finding.decision.lane} (score ${finding.decision.rank_score}, rule ${finding.decision.matched_rule})`,
    );
    console.log(`Action:       ${finding.decision.recommended_action.summary}`);
    for (const line of finding.decision.explanation ?? []) console.log(`  - ${line}`);
  }
  console.log(`Detail:       ${client.baseUrlValue}/findings/${finding.id}`);
  if (finding.description) {
    console.log(`\n${truncate(finding.description, 4000)}`);
  }
  if (finding.agent?.verification_plan) {
    console.log(`\nVerification plan:\n${finding.agent.verification_plan}`);
  }
  console.log(`\nPrompt: secure-hub prompt ${finding.id} --task remediate`);
});

const status = addConnectionOptions(
  new Command("status")
    .description("Change a finding's triage status")
    .argument("<id>", "finding id")
    .argument("<status>", `one of ${FINDING_STATUSES.join(", ")}`)
    .option("--note <note>", "reason or context")
    .option("--until <iso>", "required expiry when status is risk_accepted")
    .option("--reason <reason>", "required reason when status is risk_accepted")
    .option("--json", "print JSON"),
).action(async (id: string, nextStatus: string, options) => {
  if (!isFindingStatus(nextStatus)) {
    throw new UsageError(`Unknown status "${nextStatus}". Use one of: ${FINDING_STATUSES.join(", ")}`);
  }
  if (nextStatus === "risk_accepted" && (!options.until || !options.reason)) {
    throw new UsageError("risk_accepted requires --until <iso> and --reason <text>");
  }
  const client = await getClient(options);
  const result = await client.patch<{ status: string; verificationStatus: string }>(`/api/v1/findings/${id}`, {
    status: nextStatus,
    note: options.note,
    risk_accepted_until: options.until,
    risk_accepted_reason: options.reason,
  });
  if (options.json) {
    printJson(result);
  } else {
    console.log(`finding ${id}: status ${result.status}, verification ${result.verificationStatus}`);
  }
});

const verify = addConnectionOptions(
  new Command("verify")
    .description("Record a verification result for a finding")
    .argument("<id>", "finding id")
    .requiredOption("--result <result>", "verified|failed|blocked")
    .option("--method <method>", "rerun|artex_retest|manual|other", "manual")
    .option("--note <note>", "what you ran and observed")
    .option("--run-id <id>", "run id that establishes coverage of the finding subject")
    .option("--force", "override the coverage gate (requires --reason)")
    .option("--reason <reason>", "reason for overriding coverage or manual verification")
    .option("--json", "print JSON"),
).action(async (id: string, options) => {
  if (!["verified", "failed", "blocked"].includes(options.result)) {
    throw new UsageError("--result must be verified, failed or blocked");
  }
  if (!["rerun", "artex_retest", "manual", "other"].includes(options.method)) {
    throw new UsageError("--method must be rerun, artex_retest, manual or other");
  }
  const client = await getClient(options);
  const result = await client.post<{ status: string; verificationStatus: string }>(
    `/api/v1/findings/${id}/verification`,
    {
      result: options.result,
      method: options.method,
      note: options.note,
      run_id: options.runId,
      force: options.force || undefined,
      reason: options.reason,
    },
  );
  if (options.json) {
    printJson(result);
  } else {
    console.log(`finding ${id}: status ${result.status}, verification ${result.verificationStatus}`);
  }
});

const note = addConnectionOptions(
  new Command("note")
    .description("Add a note to a finding's timeline")
    .argument("<id>", "finding id")
    .argument("<note>", "note text")
    .option("--json", "print JSON"),
).action(async (id: string, text: string, options) => {
  const client = await getClient(options);
  const result = await client.post(`/api/v1/findings/${id}/notes`, { note: text });
  if (options.json) printJson(result);
  else console.log(`note added to ${id}`);
});

const prompt = addConnectionOptions(
  new Command("prompt")
    .description("Print an agent remediation or verification prompt")
    .argument("<id>", "finding id")
    .option("--task <task>", "remediate|verify", "remediate"),
).action(async (id: string, options) => {
  if (!["remediate", "verify"].includes(options.task)) {
    throw new UsageError("--task must be remediate or verify");
  }
  const client = await getClient(options);
  const text = await client.request<string>(`/api/v1/findings/${id}/prompt?task=${options.task}`, {
    rawResponse: true,
  });
  process.stdout.write(text.endsWith("\n") ? text : `${text}\n`);
});

export const promptCommand = prompt;

export const findingsCommand = new Command("findings")
  .description("Query and update findings")
  .addCommand(list)
  .addCommand(show)
  .addCommand(status)
  .addCommand(verify)
  .addCommand(note);
