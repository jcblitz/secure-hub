import { Command } from "commander";
import { getClient } from "../client";
import { addConnectionOptions } from "../options";
import { printJson } from "../output";

export const metricsCommand = addConnectionOptions(
  new Command("metrics")
    .description("Show program prioritization and remediation metrics")
    .option("--campaign <slug>", "filter by campaign")
    .option("--target <slug>", "filter by target")
    .option("--from <date>", "window start (ISO date)")
    .option("--to <date>", "window end (ISO date)")
    .option("--json", "print JSON"),
).action(async (options) => {
  const params = new URLSearchParams();
  if (options.campaign) params.set("campaign", options.campaign);
  if (options.target) params.set("target", options.target);
  if (options.from) params.set("from", options.from);
  if (options.to) params.set("to", options.to);
  const client = await getClient(options);
  const metrics = await client.get<Record<string, unknown>>(`/api/v1/metrics?${params.toString()}`);
  if (options.json) {
    printJson(metrics);
    return;
  }
  const entries: Array<[string, unknown]> = [
    ["Active vulnerabilities", metrics.active_vulnerabilities],
    ["Verified fix rate", metrics.verified_fix_rate],
    ["False closure rate", metrics.false_closure_rate],
    ["Reopen rate", metrics.reopen_rate],
    ["Merge precision", metrics.merge_precision],
    ["Queue owner coverage", metrics.queue_owner_coverage],
    ["Queue action coverage", metrics.queue_action_coverage],
    ["Enrichment coverage", metrics.enrichment_coverage],
    ["KEV/exposed MTTR hours", metrics.kev_exposed_mttm_hours],
    ["Risk-weighted resolved", metrics.risk_weighted_resolved],
    ["Effort hours recorded", metrics.effort_hours_recorded],
    ["Risk-weighted per effort hour", metrics.weighted_risk_per_effort_hour],
  ];
  for (const [label, value] of entries) console.log(`${label}: ${value === null || value === undefined ? "n/a" : String(value)}`);
});
