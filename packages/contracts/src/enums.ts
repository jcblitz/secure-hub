export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export type Severity = (typeof SEVERITIES)[number];

export const FINDING_STATUSES = [
  "open",
  "confirmed",
  "in_progress",
  "fixed",
  "resolved",
  "false_positive",
  "risk_accepted",
  "duplicate",
  "ignored",
] as const;
export type FindingStatus = (typeof FINDING_STATUSES)[number];

export const VERIFICATION_STATUSES = [
  "not_assessed",
  "unverified",
  "verified",
  "blocked",
  "failed",
] as const;
export type VerificationStatus = (typeof VERIFICATION_STATUSES)[number];

export const DETECTION_STATES = ["detected", "not_detected"] as const;
export type DetectionState = (typeof DETECTION_STATES)[number];

export const RUN_STATUSES = ["complete", "partial", "failed"] as const;
export type RunStatus = (typeof RUN_STATUSES)[number];

export const TARGET_KINDS = ["repo", "web", "api", "host", "network", "mobile", "other"] as const;
export type TargetKind = (typeof TARGET_KINDS)[number];

export const LINK_STATES = ["suggested", "accepted", "dismissed"] as const;
export type LinkState = (typeof LINK_STATES)[number];

export const VERIFICATION_METHODS = ["rerun", "artex_retest", "manual", "other"] as const;
export type VerificationMethod = (typeof VERIFICATION_METHODS)[number];

export const API_SCOPES = ["read", "ingest", "write"] as const;
export type ApiScope = (typeof API_SCOPES)[number];

export const FINDING_EVENT_KINDS = [
  "created",
  "status_changed",
  "verification_changed",
  "not_detected",
  "re_detected",
  "regressed",
  "note",
  "link",
] as const;
export type FindingEventKind = (typeof FINDING_EVENT_KINDS)[number];

export const KNOWN_TOOLS = ["security-audit-skill", "artex", "sarif", "aikido", "trivy"] as const;
export type KnownTool = (typeof KNOWN_TOOLS)[number];

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function isFindingStatus(value: string): value is FindingStatus {
  return (FINDING_STATUSES as readonly string[]).includes(value);
}

export function isVerificationStatus(value: string): value is VerificationStatus {
  return (VERIFICATION_STATUSES as readonly string[]).includes(value);
}

export function normalizeSeverity(value: string | null | undefined): Severity {
  const v = (value ?? "").trim().toLowerCase();
  if (v === "informational" || v === "info") return "info";
  if (isSeverity(v)) return v;
  return "info";
}
