import { Command } from "commander";
import { CliError } from "./errors";
import { ingestCommand } from "./commands/ingest";
import { findingsCommand, promptCommand } from "./commands/findings";
import { queueCommand } from "./commands/queue";
import { vulnerabilitiesCommand } from "./commands/vulnerabilities";
import { policyCommand } from "./commands/policy";
import { contextCommand } from "./commands/context";
import { plansCommand } from "./commands/plans";
import { clustersCommand } from "./commands/clusters";
import { metricsCommand } from "./commands/metrics";
import {
  campaignsCommand,
  labelsCommand,
  loginCommand,
  statusCommand,
  targetsCommand,
} from "./commands/catalog";

const program = new Command();

program
  .name("secure-hub")
  .description("Ingest, query and remediate security findings from the secure-hub CLI")
  .version("0.1.0")
  .showHelpAfterError();

program.addCommand(loginCommand);
program.addCommand(statusCommand);
program.addCommand(ingestCommand);
program.addCommand(findingsCommand);
program.addCommand(queueCommand);
program.addCommand(vulnerabilitiesCommand);
program.addCommand(policyCommand);
program.addCommand(contextCommand);
program.addCommand(plansCommand);
program.addCommand(clustersCommand);
program.addCommand(metricsCommand);
program.addCommand(promptCommand);
program.addCommand(targetsCommand);
program.addCommand(campaignsCommand);
program.addCommand(labelsCommand);

program.parseAsync(process.argv).catch((error) => {
  if (error instanceof CliError) {
    console.error(`error: ${error.message}`);
    process.exitCode = error.exitCode;
    return;
  }
  console.error(error instanceof Error ? error.message : String(error));
  process.exitCode = 1;
});
