import type {
  ContextConfidence,
  DetectionState,
  FindingStatus,
  FixState,
  LifecycleBucket,
  Severity,
  VerificationStatus,
} from "./enums";
import { SEVERITY_RANK, normalizeSeverity } from "./enums";
import { normalizeCweIds, extractAdvisoryIds, isSecretFinding } from "./weakness";

export interface VulnerabilityMemberLike {
  severity: Severity | string;
  status?: FindingStatus | string | null;
  verificationStatus?: VerificationStatus | string | null;
  detectionState?: DetectionState | string | null;
  confidence?: string | number | null;
  category?: string | null;
  title?: string | null;
  cwe?: string[] | null;
  advisory_ids?: string[] | null;
  advisoryIds?: string[] | null;
  fix?: FixMetadataLike | null;
  evidence?: Record<string, unknown> | null;
  remediation?: Record<string, unknown> | null;
  sourceMetadata?: Record<string, unknown> | null;
  riskAcceptedUntil?: Date | string | null;
  tool?: string | null;
  ruleId?: string | null;
  rule_id?: string | null;
}

export interface FixMetadataLike {
  available?: boolean | null;
  versions?: string[] | null;
  package?: string | null;
  ecosystem?: string | null;
  purl?: string | null;
  notes?: string | null;
}

export interface FixMetadata {
  available: boolean | null;
  versions: string[];
  package: string | null;
  ecosystem: string | null;
  purl: string | null;
  installedVersions: string[];
  source: string;
}

function confidenceRank(value: ContextConfidence): number {
  switch (value) {
    case "high":
      return 3;
    case "medium":
      return 2;
    case "low":
      return 1;
    default:
      return 0;
  }
}

export function normalizeConfidenceBucket(value: unknown): ContextConfidence {
  if (typeof value === "string") {
    const v = value.trim().toLowerCase();
    if (v.includes("high")) return "high";
    if (v.includes("medium") || v.includes("moderate")) return "medium";
    if (v.includes("low")) return "low";
  }
  if (typeof value === "number" && Number.isFinite(value)) {
    if (value >= 0.8) return "high";
    if (value >= 0.5) return "medium";
    if (value > 0) return "low";
  }
  return "unknown";
}

export function aggregateSeverity(members: VulnerabilityMemberLike[]): {
  severity: Severity;
  unscored: boolean;
} {
  if (!members.length) return { severity: "unscored", unscored: true };
  let best: Severity = "unscored";
  let bestRank = -1;
  let scorable = 0;
  for (const member of members) {
    const severity = normalizeSeverity(typeof member.severity === "string" ? member.severity : undefined);
    if (severity !== "unscored") scorable += 1;
    const rank = SEVERITY_RANK[severity];
    if (rank > bestRank) {
      best = severity;
      bestRank = rank;
    }
  }
  return { severity: scorable === 0 ? "unscored" : best, unscored: scorable === 0 };
}

export function aggregateConfidence(members: VulnerabilityMemberLike[]): ContextConfidence {
  let best: ContextConfidence = "unknown";
  for (const member of members) {
    const bucket = normalizeConfidenceBucket(member.confidence);
    if (confidenceRank(bucket) > confidenceRank(best)) best = bucket;
  }
  return best;
}

export function aggregateAdvisoryIds(members: VulnerabilityMemberLike[]): string[] {
  const out = new Set<string>();
  for (const member of members) {
    for (const id of extractAdvisoryIds({
      advisory_ids: member.advisory_ids ?? member.advisoryIds ?? [],
      evidence: member.evidence ?? undefined,
      sourceMetadata: member.sourceMetadata ?? undefined,
    })) {
      out.add(id);
    }
  }
  return [...out].sort();
}

export function aggregateCweIds(members: VulnerabilityMemberLike[]): string[] {
  const out = new Set<string>();
  for (const member of members) {
    for (const id of normalizeCweIds(member.cwe ?? [])) out.add(id);
  }
  return [...out].sort();
}

function stringList(value: unknown): string[] {
  if (typeof value === "string" && value.trim()) return [value.trim()];
  if (Array.isArray(value)) {
    return value.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0);
  }
  return [];
}

export function deriveFixMetadata(members: VulnerabilityMemberLike[]): FixMetadata {
  const versions = new Set<string>();
  const installedVersions = new Set<string>();
  let pkg: string | null = null;
  let ecosystem: string | null = null;
  let purl: string | null = null;
  let explicitAvailable: boolean | null = null;
  let source = "none";

  const add = (candidate: Partial<FixMetadata>) => {
    if (candidate.versions) for (const version of candidate.versions) versions.add(version);
    if (candidate.installedVersions) for (const version of candidate.installedVersions) installedVersions.add(version);
    if (!pkg && candidate.package) pkg = candidate.package;
    if (!ecosystem && candidate.ecosystem) ecosystem = candidate.ecosystem;
    if (!purl && candidate.purl) purl = candidate.purl;
  };

  for (const member of members) {
    if (member.fix) {
      add({
        versions: stringList(member.fix.versions),
        package: member.fix.package ?? null,
        ecosystem: member.fix.ecosystem ?? null,
        purl: member.fix.purl ?? null,
      });
      if (typeof member.fix.available === "boolean") explicitAvailable = explicitAvailable ?? member.fix.available;
      if (member.fix.versions?.length || member.fix.available) source = "canonical_fix";
    }
    const evidence = member.evidence ?? {};
    const fixed = [
      ...stringList(evidence.fixed_version),
      ...stringList(evidence.fixed_versions),
      ...stringList(evidence.patched_versions),
      ...stringList(evidence.patched_version),
    ];
    if (fixed.length) {
      add({ versions: fixed });
      source = "evidence_fix";
    }
    const installed = [
      ...stringList(evidence.installed_version),
      ...stringList(evidence.installed_versions),
      ...stringList(evidence.version),
    ];
    if (installed.length) add({ installedVersions: installed });
    const evidencePkg = typeof evidence.pkg_name === "string" ? evidence.pkg_name : typeof evidence.affected_package === "string" ? evidence.affected_package : null;
    if (evidencePkg) add({ package: evidencePkg });
    if (typeof evidence.purl === "string") add({ purl: evidence.purl });
    if (typeof evidence.ecosystem === "string") add({ ecosystem: evidence.ecosystem });
    if (typeof evidence.status === "string" && /will_not_fix|end_of_life|not_affected/i.test(evidence.status)) {
      source = "evidence_no_fix";
    }
    const remediation = member.remediation ?? {};
    if (typeof remediation.strategy === "string" || Array.isArray(remediation.code_changes)) {
      if (!source || source === "none") source = "remediation_guidance";
    }
  }

  const available = explicitAvailable ?? (versions.size > 0 ? true : null);
  return {
    available,
    versions: [...versions],
    package: pkg,
    ecosystem,
    purl,
    installedVersions: [...installedVersions],
    source,
  };
}

export function deriveFixState(members: VulnerabilityMemberLike[]): FixState {
  const metadata = deriveFixMetadata(members);
  if (metadata.versions.length > 0 || metadata.available === true) return "fixed_available";
  if (metadata.available === false || metadata.source === "evidence_no_fix") return "no_fix_known";
  for (const member of members) {
    const remediation = member.remediation ?? {};
    if (typeof remediation.strategy === "string" && remediation.strategy.trim()) return "patch_available";
    if (Array.isArray(remediation.code_changes) && remediation.code_changes.length > 0) return "patch_available";
    if (member.fix?.available === true) return "patch_available";
  }
  return "unknown";
}

function isMemberDone(member: VulnerabilityMemberLike): boolean {
  const status = member.status ?? "";
  const verification = member.verificationStatus ?? "";
  if (status === "false_positive" || status === "duplicate" || status === "ignored") return true;
  if (verification === "verified") return true;
  return (status === "fixed" || status === "resolved") && verification === "verified";
}

function isMemberAccepted(member: VulnerabilityMemberLike, now: Date): boolean {
  if (member.status !== "risk_accepted") return false;
  if (!member.riskAcceptedUntil) return true;
  const until = member.riskAcceptedUntil instanceof Date ? member.riskAcceptedUntil : new Date(member.riskAcceptedUntil);
  if (Number.isNaN(until.getTime())) return true;
  return until.getTime() > now.getTime();
}

function isMemberVerify(member: VulnerabilityMemberLike): boolean {
  const status = member.status ?? "";
  const verification = member.verificationStatus ?? "";
  if (status === "fixed" || status === "resolved") return verification !== "verified";
  if (status === "open" || status === "confirmed" || status === "in_progress") {
    return member.detectionState === "not_detected";
  }
  return false;
}

function isMemberActive(member: VulnerabilityMemberLike): boolean {
  const status = member.status ?? "";
  return (
    (status === "open" || status === "confirmed" || status === "in_progress") &&
    member.detectionState !== "not_detected"
  );
}

export function aggregateLifecycle(
  members: VulnerabilityMemberLike[],
  now: Date = new Date(),
): LifecycleBucket {
  if (!members.length) return "done";
  if (members.every(isMemberDone)) return "done";
  if (members.every((member) => isMemberDone(member) || isMemberAccepted(member, now))) {
    if (members.some((member) => isMemberAccepted(member, now))) return "accepted";
    return "done";
  }
  if (members.some(isMemberActive)) return "active";
  if (members.some((member) => member.status === "risk_accepted" && !isMemberAccepted(member, now))) return "active";
  if (members.some(isMemberVerify)) return "verify";
  return "done";
}

export function aggregateTimeSensitivity(members: VulnerabilityMemberLike[]): "secret" | "none" {
  return members.some((member) =>
    isSecretFinding({
      category: member.category,
      title: member.title,
      cwe: member.cwe,
      evidence: member.evidence,
      sourceMetadata: member.sourceMetadata,
    }),
  )
    ? "secret"
    : "none";
}

export function memberRuleKey(member: VulnerabilityMemberLike): string {
  const rule = member.ruleId ?? member.rule_id;
  if (typeof rule === "string" && rule.trim()) return rule.trim();
  if (typeof member.category === "string" && member.category.trim()) return member.category.trim();
  return "unknown";
}
