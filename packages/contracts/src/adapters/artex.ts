import type { CanonicalFindingInput } from "../schemas";
import {
  normalizeSeverity,
  type FindingStatus,
  type VerificationStatus,
} from "../enums";
import { normalizeText, sha256Hex } from "../identity";
import type { AdapterOptions, AdapterResult, ToolAdapter } from "./types";
import { asArray, asRecord, dedupeFindings, numberValue, str } from "./common";
import { normalizeAdvisoryIds, normalizeCweIds } from "../weakness";

const STATUS_MAP: Record<string, FindingStatus> = {
  pending: "open",
  open: "open",
  in_progress: "in_progress",
  confirmed: "confirmed",
  resolved: "resolved",
  fixed: "fixed",
  false_positive: "false_positive",
  ignored: "ignored",
  duplicate: "duplicate",
  risk_accepted: "risk_accepted",
};

const VERIFICATION_MAP: Record<string, VerificationStatus> = {
  verified: "verified",
  unverified: "unverified",
  blocked: "blocked",
  not_assessed: "not_assessed",
  false_positive: "not_assessed",
};

interface ArtexAsset {
  id?: unknown;
  type?: unknown;
  label?: unknown;
  value?: unknown;
}

function strListFrom(value: unknown): string[] {
  if (typeof value === "string") return value.split(/[\s,]+/).filter(Boolean);
  if (Array.isArray(value)) return value.filter((entry): entry is string => typeof entry === "string");
  return [];
}

function extractUrl(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const match = value.match(/https?:\/\/[^\s"'<>]+/i);
  return match?.[0];
}

function assetKind(asset: ArtexAsset, label: string): "url" | "domain" | "ip" | "host" | "app" | "other" {
  const type = normalizeText(str(asset.type));
  if (type.includes("url") || extractUrl(label)) return "url";
  if (type.includes("domain") || /^[a-z0-9.-]+\.[a-z]{2,}(:\d+)?$/i.test(label)) return "domain";
  if (type.includes("ip") || /^\d{1,3}(\.\d{1,3}){3}(:\d+)?$/.test(label)) return "ip";
  if (type.includes("host")) return "host";
  if (type.includes("app") || type.includes("bundle")) return "app";
  return "other";
}

function artexStatus(raw: string | undefined): FindingStatus {
  return STATUS_MAP[normalizeText(raw)] ?? "open";
}

function artexVerification(raw: string | undefined): VerificationStatus {
  return VERIFICATION_MAP[normalizeText(raw)] ?? "not_assessed";
}

function artexFingerprint(finding: Record<string, unknown>, assetLabels: string[]): string {
  const basis = [
    normalizeText(str(finding.vulnclass)),
    assetLabels.map(normalizeText).sort().join(","),
    normalizeText(str(finding.param_id)),
    normalizeText(str(finding.name)),
  ].join("\0");
  return `artex:${sha256Hex(basis)}`;
}

export function parseArtex(data: unknown, options: AdapterOptions = {}): AdapterResult {
  let items: unknown[] = [];
  if (Array.isArray(data)) {
    items = data;
  } else {
    const root = asRecord(data);
    if (!root) throw new Error("ARTEX input must be an array, or an object with items/findings");
    if (Array.isArray(root.items)) items = root.items;
    else if (Array.isArray(root.findings)) items = root.findings;
    else throw new Error("ARTEX input must be an array, or an object with items/findings");
  }

  const findings: CanonicalFindingInput[] = [];
  const taskIds = new Set<string>();

  for (const raw of items) {
    const item = asRecord(raw);
    if (!item) continue;
    const vulnclass = str(item.vulnclass);
    const name = str(item.name);
    const title = name || vulnclass;
    if (!title) continue;

    const assets = asArray(item.assets)
      .map(asRecord)
      .filter((a): a is Record<string, unknown> => Boolean(a)) as ArtexAsset[];

    const assetLabels = assets
      .map((a) => str(a.label) ?? str(a.value) ?? str(a.id) ?? "")
      .filter(Boolean);
    const fingerprint = artexFingerprint(item, assetLabels);
    const taskId = str(item.task_id);
    if (taskId) taskIds.add(taskId);

    const firstAsset = assets[0];
    const firstLabel = firstAsset ? str(firstAsset.label) ?? str(firstAsset.value) ?? "" : "";
    const firstUrl = extractUrl(firstLabel);

    const rawStatus = str(item.status);
    let status = artexStatus(rawStatus);
    let verification = artexVerification(str(item.verification_status));
    if (normalizeText(str(item.verification_status)) === "false_positive") {
      status = "false_positive";
      verification = "not_assessed";
    }

    const summary = str(item.summary);
    const report = str(item.report);

    findings.push({
      source_id: str(item.finding_id) ?? str(item.id) ?? fingerprint,
      source_fingerprint: fingerprint,
      title,
      description: summary ?? report ?? "",
      root_cause: str(item.verification_note) || undefined,
      category: vulnclass,
      cwe: normalizeCweIds(strListFrom(item.cwe ?? item.cwe_ids)),
      advisory_ids: normalizeAdvisoryIds(strListFrom(item.advisory_ids ?? item.cve_ids ?? item.cve)),
      rule_id: str(item.vulnclass),
      severity: normalizeSeverity(str(item.severity)),
      confidence: str(item.confidence_rationale) || undefined,
      status_hint: status,
      verification_hint: verification,
      location: firstAsset
        ? firstUrl
          ? { kind: "url", url: firstUrl, asset: firstLabel, description: vulnclass }
          : { kind: "asset", asset: firstLabel, description: vulnclass }
        : undefined,
      assets: assets.map((asset) => {
        const label = str(asset.label) ?? str(asset.value) ?? str(asset.id) ?? "asset";
        return { kind: assetKind(asset, label), value: label, label: str(asset.label) };
      }),
      evidence: {
        summary,
        report,
        evidence: str(item.evidence),
        traffic_count: numberValue(item.traffic_count),
        poe_level: numberValue(item.poe_level),
        verification_note: str(item.verification_note),
        counterevidence: str(item.counterevidence),
        report_state: str(item.report_state),
        assets: assetLabels,
      },
      severity_detail: { severity: str(item.severity) },
      source_verdict: rawStatus,
      source_metadata: {
        artex_finding_id: str(item.finding_id),
        artex_node_id: str(item.id),
        task_id: taskId,
        report_state: str(item.report_state),
        poe_level: numberValue(item.poe_level),
        traffic_count: numberValue(item.traffic_count),
      },
      raw,
    });
  }

  return {
    tool: "artex",
    toolVersion: options.toolVersion,
    sourceRef:
      options.sourceRef ??
      (taskIds.size === 1 ? `artex:task:${[...taskIds][0]}` : taskIds.size > 1 ? "artex:multiple-tasks" : undefined),
    runStatus: options.partial ? "partial" : "complete",
    findings: dedupeFindings(findings),
    notDetectedFingerprints: [],
    metadata: { tasks: [...taskIds] },
  };
}

export const artexAdapter: ToolAdapter = {
  id: "artex",
  parse: parseArtex,
};
