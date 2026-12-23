import { randomUUID } from "node:crypto";
import {
  IngestEnvelopeSchema,
  detectShape,
  parseAikido,
  parseArtex,
  parseSarif,
  parseSecurityAudit,
  parseSixPhase,
  parseTrivy,
  type AdapterResult,
} from "@secure-hub/contracts";
import { getDb } from "@/db/client";
import { runArtifacts } from "@/db/schema";
import type { Actor } from "@/lib/auth/api";
import { ApiError, parseOrThrow } from "@/lib/http";
import { ingestEnvelope, type IngestCounts } from "./service";

export type ArtifactKind = "findings" | "sarif" | "report" | "baseline" | "coverage" | "other";

export interface UploadedFile {
  filename: string;
  contentType: string;
  size: number;
  text: string;
}

export interface ImportUploadInput {
  targetSlug: string;
  campaign: string;
  sourceRef?: string;
  partial?: boolean;
  files: UploadedFile[];
}

export interface ImportUploadResult {
  runId: string;
  counts: IngestCounts;
  primaryFilename: string;
  artifacts: Array<{ id: string; filename: string; kind: ArtifactKind; size: number }>;
}

const MAX_FILE_BYTES = 10 * 1024 * 1024;
const MAX_TOTAL_BYTES = 25 * 1024 * 1024;
const ALLOWED_EXTENSION = /\.(json|sarif|md|markdown|txt)$/i;

export function safeFilename(name: string): string {
  const base = name.split(/[\\/]/).pop() ?? "file";
  const cleaned = base.replace(/[\u0000-\u001f\u007f"]/g, "").trim();
  return (cleaned || "file").slice(0, 200);
}

function contentTypeFor(file: UploadedFile): string {
  if (/\.(json|sarif)$/i.test(file.filename)) return "application/json; charset=utf-8";
  if (/\.(md|markdown)$/i.test(file.filename)) return "text/markdown; charset=utf-8";
  return "text/plain; charset=utf-8";
}

function classifyArtifact(file: UploadedFile, primary: UploadedFile): ArtifactKind {
  if (file === primary) return "findings";
  const lower = file.filename.toLowerCase();
  if (lower.endsWith(".sarif")) return "sarif";
  if (lower.includes("baseline")) return "baseline";
  if (lower.includes("coverage")) return "coverage";
  if (/\.(md|markdown|txt)$/i.test(lower)) return "report";
  if (lower.endsWith(".json")) {
    try {
      if (detectShape(JSON.parse(file.text)) === "sarif") return "sarif";
    } catch {
      // A non-findings JSON artifact that is not valid JSON is still stored as text.
    }
  }
  return "other";
}

interface Candidate {
  file: UploadedFile;
  result: AdapterResult;
  rank: number;
  shape: string;
}

function findPrimaryFindings(files: UploadedFile[]): Candidate {
  const candidates: Candidate[] = [];
  for (const file of files) {
    if (!/\.(json|sarif)$/i.test(file.filename)) continue;
    let data: unknown;
    try {
      data = JSON.parse(file.text);
    } catch {
      if (/findings\.json$/i.test(file.filename) || /\.sarif$/i.test(file.filename)) {
        throw new ApiError(
          400,
          "invalid_findings",
          `${safeFilename(file.filename)} is not valid JSON. Upload a findings.json, or an ARTEX, Aikido or Trivy JSON report.`,
        );
      }
      continue;
    }
    const shape = detectShape(data);
    if (shape === "six-phase" || shape === "unit-review") {
      candidates.push({ file, result: parseSecurityAudit(data), rank: 0, shape });
    } else if (shape === "sarif") {
      candidates.push({ file, result: parseSarif(data), rank: 1, shape });
    } else if (shape === "artex") {
      candidates.push({ file, result: parseArtex(data), rank: 2, shape });
    } else if (shape === "aikido") {
      candidates.push({ file, result: parseAikido(data), rank: 2, shape });
    } else if (shape === "trivy") {
      candidates.push({ file, result: parseTrivy(data), rank: 2, shape });
    } else if (
      shape === "unknown" &&
      Array.isArray(data) &&
      data.length === 0 &&
      /findings\.json$/i.test(file.filename)
    ) {
      // A clean six-phase audit is an empty array. Treat it as a complete run so
      // findings missing from this audit are reconciled.
      candidates.push({ file, result: parseSixPhase(data), rank: 0, shape: "six-phase" });
    }
  }

  if (!candidates.length) {
    throw new ApiError(
      400,
      "no_findings",
      "No findings file was recognized. Upload findings.json from security-audit-skill, or a SARIF, ARTEX, Aikido or Trivy JSON report.",
    );
  }

  const bestRank = Math.min(...candidates.map((candidate) => candidate.rank));
  const best = candidates.filter((candidate) => candidate.rank === bestRank);
  if (best.length > 1) {
    throw new ApiError(
      400,
      "multiple_findings",
      `More than one findings file was uploaded (${best.map((candidate) => safeFilename(candidate.file.filename)).join(", ")}). Import one findings file per run; other files are stored as artifacts.`,
    );
  }
  return best[0]!;
}

export async function importTargetFiles(
  input: ImportUploadInput,
  actor: Actor,
): Promise<ImportUploadResult> {
  if (!input.files.length) {
    throw new ApiError(400, "no_files", "Select at least one file to import");
  }

  let total = 0;
  for (const file of input.files) {
    if (!ALLOWED_EXTENSION.test(file.filename)) {
      throw new ApiError(
        400,
        "unsupported_file",
        `${safeFilename(file.filename)} is not a supported text file. Use .json, .sarif, .md, .markdown or .txt.`,
      );
    }
    const size = Buffer.byteLength(file.text, "utf8");
    if (size > MAX_FILE_BYTES) {
      throw new ApiError(413, "file_too_large", `${safeFilename(file.filename)} exceeds the 10 MB limit`);
    }
    total += size;
  }
  if (total > MAX_TOTAL_BYTES) {
    throw new ApiError(413, "upload_too_large", "The upload exceeds the 25 MB total limit");
  }

  const primary = findPrimaryFindings(input.files);
  const artifactRows = input.files.map((file) => ({
    id: randomUUID(),
    filename: safeFilename(file.filename),
    contentType: contentTypeFor(file),
    size: Buffer.byteLength(file.text, "utf8"),
    kind: classifyArtifact(file, primary.file),
    content: file.text,
  }));

  const envelope = parseOrThrow(IngestEnvelopeSchema, {
    tool: primary.result.tool,
    tool_version: primary.result.toolVersion,
    target: { slug: input.targetSlug },
    campaign: input.campaign,
    run: {
      external_id: randomUUID(),
      source_ref: input.sourceRef || primary.result.sourceRef,
      status: input.partial ? "partial" : primary.result.runStatus,
      completed_at: new Date().toISOString(),
    },
    findings: primary.result.findings,
    not_detected_fingerprints: primary.result.notDetectedFingerprints,
    metadata: {
      ...(primary.result.metadata ?? {}),
      import: "ui",
      primary_filename: safeFilename(primary.file.filename),
      uploaded_files: artifactRows.map((row) => ({
        filename: row.filename,
        size: row.size,
        kind: row.kind,
      })),
    },
  });

  const result = await ingestEnvelope(envelope, actor);

  await getDb()
    .insert(runArtifacts)
    .values(artifactRows.map((row) => ({ ...row, runId: result.runId })));

  return {
    runId: result.runId,
    counts: result.counts,
    primaryFilename: safeFilename(primary.file.filename),
    artifacts: artifactRows.map((row) => ({
      id: row.id,
      filename: row.filename,
      kind: row.kind,
      size: row.size,
    })),
  };
}
