import { randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  IngestEnvelopeSchema,
  dedupeFindings,
  detectShape,
  parseAikido,
  parseArtex,
  parseSarif,
  parseSixPhase,
  parseTrivy,
  parseUnitReview,
  type AdapterResult,
  type CanonicalFindingInput,
  type IngestEnvelopeInput,
  type RunStatus,
  type TargetKind,
} from "@secure-hub/contracts";
import { getClient } from "./client";
import { UsageError } from "./errors";
import { printJson } from "./output";

export interface IngestCommandOptions {
  target: string;
  campaign: string;
  createTarget?: boolean;
  targetName?: string;
  targetKind?: string;
  label?: string[];
  createCampaign?: boolean;
  sourceRef?: string;
  runId?: string;
  partial?: boolean;
  /** Commander's --no-reconcile flag; undefined means the default applies. */
  reconcile?: boolean;
  dryRun?: boolean;
  json?: boolean;
  tool?: string;
  toolVersion?: string;
  url?: string;
  token?: string;
}

interface IngestResponse {
  runId: string;
  counts: {
    created: number;
    updated: number;
    unchanged: number;
    notDetected: number;
    reopened: number;
    linksSuggested: number;
  };
  run_url: string;
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function readJsonInput(file: string): Promise<unknown> {
  let text: string;
  try {
    text = file === "-" ? await readStdin() : await readFile(file, "utf8");
  } catch (error) {
    throw new UsageError(`Cannot read ${file}: ${error instanceof Error ? error.message : "read failed"}`);
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new UsageError(`${file} is not valid JSON`);
  }
}

export function parseAuditFile(data: unknown, tool: string | undefined): AdapterResult {
  const shape = detectShape(data);
  if (tool === "six-phase" || shape === "six-phase") return parseSixPhase(data);
  if (tool === "unit-review" || shape === "unit-review") return parseUnitReview(data);
  // A clean six-phase audit is an empty array; it must still create a complete
  // run so findings missing from this audit are reconciled.
  if (shape === "unknown" && Array.isArray(data) && data.length === 0) return parseSixPhase(data);
  throw new UsageError(
    `Unrecognized security-audit output (detected: ${shape}). Expected six-phase findings.json or unit-review findings.json; use --tool to force a workflow.`,
  );
}

function combineResults(results: AdapterResult[]): AdapterResult {
  const first = results[0];
  if (!first) throw new UsageError("No input files");
  const tools = new Set(results.map((result) => result.tool));
  if (tools.size > 1) {
    throw new UsageError(`Mixed tools in one run: ${[...tools].join(", ")}. Ingest them separately.`);
  }
  const runStatus: RunStatus = results.some((result) => result.runStatus !== "complete") ? "partial" : "complete";
  const findings: CanonicalFindingInput[] = dedupeFindings(results.flatMap((result) => result.findings));
  return {
    tool: first.tool,
    toolVersion: first.toolVersion,
    sourceRef: results.map((result) => result.sourceRef).find(Boolean),
    runStatus,
    findings,
    notDetectedFingerprints: results.flatMap((result) => result.notDetectedFingerprints),
    metadata: Object.assign({}, ...results.map((result) => result.metadata ?? {})),
  };
}

function buildEnvelope(
  result: AdapterResult,
  options: IngestCommandOptions,
  files: string[],
): IngestEnvelopeInput {
  const runStatus: RunStatus =
    options.partial || options.reconcile === false || result.runStatus !== "complete" ? "partial" : "complete";
  return {
    tool: result.tool,
    tool_version: options.toolVersion ?? result.toolVersion,
    target: {
      slug: options.target,
      create: Boolean(options.createTarget),
      name: options.targetName,
      kind: (options.targetKind as TargetKind | undefined) ?? "other",
      labels: options.label,
    },
    campaign: options.campaign,
    campaign_create: Boolean(options.createCampaign),
    run: {
      external_id: options.runId ?? randomUUID(),
      source_ref: options.sourceRef ?? result.sourceRef,
      status: runStatus,
      completed_at: new Date().toISOString(),
    },
    findings: result.findings,
    not_detected_fingerprints: result.notDetectedFingerprints,
    metadata: {
      ...(result.metadata ?? {}),
      files,
      tool_run_status: options.partial ? "partial" : result.runStatus,
    },
  };
}

function validateEnvelope(envelope: IngestEnvelopeInput) {
  const parsed = IngestEnvelopeSchema.safeParse(envelope);
  if (!parsed.success) {
    const details = parsed.error.issues
      .slice(0, 10)
      .map((issue) => `${issue.path.join(".")}: ${issue.message}`)
      .join("; ");
    throw new UsageError(`Ingest payload is invalid: ${details}`);
  }
  return parsed.data;
}

export async function submitEnvelope(
  envelope: IngestEnvelopeInput,
  options: IngestCommandOptions,
): Promise<void> {
  const parsed = validateEnvelope(envelope);
  if (options.dryRun) {
    if (options.json) {
      printJson({ envelope: parsed, summary: { findings: parsed.findings.length } });
    } else {
      console.log(`dry run: ${parsed.findings.length} findings for ${parsed.target.slug} (${parsed.campaign})`);
      console.log(`tool: ${parsed.tool}; run status: ${parsed.run.status}; run id: ${parsed.run.external_id}`);
    }
    return;
  }

  const client = await getClient({ url: options.url, token: options.token });
  const response = await client.post<IngestResponse>("/api/v1/ingest/runs", parsed);
  const toolRunStatus = parsed.metadata?.tool_run_status;
  const toolPartial = typeof toolRunStatus === "string" && toolRunStatus !== "complete";
  if (options.json) {
    printJson(response);
  } else {
    const counts = response.counts;
    const statusLabel =
      parsed.run.status === "complete"
        ? "complete"
        : toolPartial
          ? "partial: the tool reported an incomplete run"
          : "partial: reconciliation skipped";
    console.log(
      `run ${response.runId} accepted (${statusLabel}): ` +
        `${counts.created} created, ${counts.updated} updated, ${counts.unchanged} unchanged, ` +
        `${counts.notDetected} not detected, ${counts.reopened} reopened, ${counts.linksSuggested} link suggestions`,
    );
    console.log(`run details: ${response.run_url}`);
  }
  if (toolPartial) {
    process.exitCode = 4;
  }
}

export async function ingestFiles(
  files: string[],
  options: IngestCommandOptions,
  parser: (data: unknown) => AdapterResult,
): Promise<void> {
  if (!files.length) throw new UsageError("Provide at least one findings file");
  const results: AdapterResult[] = [];
  for (const file of files) {
    results.push(parser(await readJsonInput(file)));
  }
  await submitEnvelope(buildEnvelope(combineResults(results), options, files), options);
}

export async function ingestAuditFiles(files: string[], options: IngestCommandOptions): Promise<void> {
  await ingestFiles(files, options, (data) => parseAuditFile(data, options.tool));
}

export async function ingestSarifFiles(files: string[], options: IngestCommandOptions): Promise<void> {
  await ingestFiles(files, options, parseSarif);
}

export async function ingestAikidoFiles(files: string[], options: IngestCommandOptions): Promise<void> {
  await ingestFiles(files, options, parseAikido);
}

export async function ingestTrivyFiles(files: string[], options: IngestCommandOptions): Promise<void> {
  await ingestFiles(files, options, parseTrivy);
}

export interface ArtexPullOptions {
  task?: string;
  export?: string;
  artexUrl?: string;
  artexToken?: string;
}

async function pullArtexFindings(options: ArtexPullOptions): Promise<unknown> {
  const baseUrl = options.artexUrl ?? process.env.ARTEX_URL;
  const token = options.artexToken ?? process.env.ARTEX_TOKEN;
  if (!baseUrl) throw new UsageError("ARTEX URL is required: pass --artex-url or set ARTEX_URL");
  if (!token) throw new UsageError("ARTEX token is required: pass --artex-token or set ARTEX_TOKEN");
  if (!options.task) throw new UsageError("ARTEX task id is required: pass --task <id>");
  let endpoint: URL;
  try {
    endpoint = new URL("/api/exploration/findings", baseUrl);
  } catch {
    throw new UsageError(`Invalid ARTEX URL: ${baseUrl}`);
  }
  endpoint.searchParams.set("task", options.task);

  let response: Response;
  try {
    response = await fetch(endpoint, {
      headers: { authorization: `Bearer ${token}`, accept: "application/json" },
    });
  } catch (error) {
    throw new UsageError(
      `Could not reach ARTEX at ${baseUrl}: ${error instanceof Error ? error.message : "connection failed"}`,
    );
  }
  if (!response.ok) {
    const text = await response.text().catch(() => "");
    throw new UsageError(`ARTEX returned ${response.status}: ${text.slice(0, 500)}`);
  }
  return response.json();
}

export async function ingestArtex(options: IngestCommandOptions & ArtexPullOptions): Promise<void> {
  const data = options.export ? await readJsonInput(options.export) : await pullArtexFindings(options);
  const result = parseArtex(data, {
    sourceRef: options.sourceRef,
    partial: options.partial,
    toolVersion: options.toolVersion,
  });
  if (!result.findings.length) {
    console.error("warning: ARTEX returned no findings");
  }
  await submitEnvelope(
    buildEnvelope(result, options, [options.export ?? `artex:task:${options.task ?? "unknown"}`]),
    options,
  );
}

export async function ingestCanonical(
  file: string,
  options: IngestCommandOptions,
): Promise<void> {
  const data = await readJsonInput(file);
  const record = data && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  if (!record) throw new UsageError("Canonical input must be an ingest envelope object");
  if (options.target) record.target = { ...(record.target as object), slug: options.target };
  if (options.campaign) record.campaign = options.campaign;
  await submitEnvelope(record as IngestEnvelopeInput, options);
}
