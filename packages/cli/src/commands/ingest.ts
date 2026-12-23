import { Command } from "commander";
import { addConnectionOptions } from "../options";
import { UsageError } from "../errors";
import { ingestAikidoFiles, ingestArtex, ingestAuditFiles, ingestCanonical, ingestSarifFiles, ingestTrivyFiles } from "../ingest";

function targetOptions(command: Command, required = true): Command {
  const withTarget = required
    ? command.requiredOption("--target <slug>", "hub target slug")
    : command.option("--target <slug>", "override the envelope target slug");
  return withTarget
    .option("--campaign <slug>", "campaign key", "main")
    .option("--create-target", "create the target if it does not exist")
    .option("--target-name <name>", "display name for a new target")
    .option("--target-kind <kind>", "repo|web|api|host|network|mobile|other", "other")
    .option("--label <label...>", "labels to attach to the target")
    .option("--create-campaign", "create the campaign if it does not exist")
    .option("--source-ref <ref>", "commit SHA or scan reference")
    .option("--run-id <id>", "idempotency key for this run")
    .option("--tool-version <version>", "version of the reporting tool")
    .option("--partial", "mark the run partial (skips not-detected reconciliation)")
    .option("--no-reconcile", "do not mark findings missing from this run as not detected")
    .option("--dry-run", "print the envelope summary without posting")
    .option("--json", "print machine-readable output");
}

const audit = addConnectionOptions(
  targetOptions(
    new Command("audit")
      .description("Ingest security-audit-skill findings.json (six-phase or unit-review)")
      .argument("<file...>", "findings.json file(s); use - for stdin")
      .option("--tool <workflow>", "auto|six-phase|unit-review", "auto"),
  ),
).action(async (files: string[], options) => {
  await ingestAuditFiles(files, options);
});

const sarif = addConnectionOptions(
  targetOptions(
    new Command("sarif")
      .description("Ingest SARIF 2.1.0 results")
      .argument("<file...>", "SARIF file(s); use - for stdin"),
  ),
).action(async (files: string[], options) => {
  await ingestSarifFiles(files, options);
});

const aikido = addConnectionOptions(
  targetOptions(
    new Command("aikido")
      .description("Ingest an Aikido 'Export all issues' JSON file")
      .argument("[file...]", "Aikido export JSON file(s); use - for stdin")
      .option("--export <file>", "read an Aikido JSON export file"),
  ),
).action(async (files: string[], options) => {
  const inputs = [...(files ?? [])];
  if (options.export) inputs.push(options.export);
  if (!inputs.length) throw new UsageError("Provide an Aikido export file");
  await ingestAikidoFiles(inputs, options);
});

const trivy = addConnectionOptions(
  targetOptions(
    new Command("trivy")
      .description("Ingest a Trivy JSON report")
      .argument("<file...>", "Trivy JSON report file(s); use - for stdin"),
  ),
).action(async (files: string[], options) => {
  await ingestTrivyFiles(files, options);
});

const artex = addConnectionOptions(
  targetOptions(
    new Command("artex")
      .description("Pull ARTEX findings for a task and ingest them")
      .option("--task <id>", "ARTEX task id")
      .option("--export <file>", "read an ARTEX JSON export instead of pulling")
      .option("--artex-url <url>", "ARTEX base URL (default: ARTEX_URL)")
      .option("--artex-token <token>", "ARTEX operator bearer JWT (default: ARTEX_TOKEN)")
      .option(
        "--complete-scan",
        "treat the ARTEX task as a complete scan of the target and reconcile missing findings",
      ),
  ),
).action(async (options) => {
  // An ARTEX task usually covers part of a target. Marking every other finding
  // not detected would be wrong unless the user explicitly says the task is the
  // complete scan scope.
  if (!options.completeScan) options.reconcile = false;
  await ingestArtex(options);
});

const canonical = addConnectionOptions(
  targetOptions(
    new Command("canonical")
      .description("Post a canonical ingest envelope")
      .argument("<file>", "canonical envelope JSON; use - for stdin"),
    false,
  ),
).action(async (file: string, options) => {
  await ingestCanonical(file, options);
});

export const ingestCommand = new Command("ingest")
  .description("Ingest findings from security tools")
  .addCommand(audit)
  .addCommand(sarif)
  .addCommand(aikido)
  .addCommand(trivy)
  .addCommand(artex)
  .addCommand(canonical);
