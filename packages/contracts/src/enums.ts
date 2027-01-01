export const SEVERITIES = ["critical", "high", "medium", "low", "info", "unscored"] as const;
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
  unscored: 0,
};

export const PRIORITY_LANES = [
  "act_now",
  "fix_now",
  "verify",
  "validate",
  "plan",
  "monitor",
  "accept",
] as const;
export type PriorityLane = (typeof PRIORITY_LANES)[number];

export const TARGET_CRITICALITIES = ["critical", "high", "medium", "low", "unknown"] as const;
export type TargetCriticality = (typeof TARGET_CRITICALITIES)[number];

export const TARGET_ENVIRONMENTS = ["prod", "staging", "dev", "test", "unknown"] as const;
export type TargetEnvironment = (typeof TARGET_ENVIRONMENTS)[number];

export const EXPOSURE_LEVELS = ["internet", "authenticated", "internal", "privileged", "unknown"] as const;
export type ExposureLevel = (typeof EXPOSURE_LEVELS)[number];

export const REACHABILITY_STATES = ["reachable", "unreachable", "unknown"] as const;
export type ReachabilityState = (typeof REACHABILITY_STATES)[number];

export const DEPENDENCY_SCOPES = ["runtime", "dev", "test", "unknown"] as const;
export type DependencyScope = (typeof DEPENDENCY_SCOPES)[number];

export const FIX_STATES = ["fixed_available", "patch_available", "no_fix_known", "unknown"] as const;
export type FixState = (typeof FIX_STATES)[number];

export const LIFECYCLE_BUCKETS = ["active", "verify", "done", "accepted"] as const;
export type LifecycleBucket = (typeof LIFECYCLE_BUCKETS)[number];

export const COVERAGE_SUBJECT_KINDS = [
  "file",
  "package",
  "url",
  "asset",
  "host",
  "endpoint",
  "repository",
  "other",
] as const;
export type CoverageSubjectKind = (typeof COVERAGE_SUBJECT_KINDS)[number];

export const COVERAGE_MATCH_MODES = ["exact", "prefix"] as const;
export type CoverageMatchMode = (typeof COVERAGE_MATCH_MODES)[number];

export const COVERAGE_SOURCES = ["declared", "inferred", "unknown"] as const;
export type CoverageSource = (typeof COVERAGE_SOURCES)[number];

export const CONTEXT_METHODS = ["manual", "import", "lockfile", "call_graph", "runtime_agent", "tool", "other"] as const;
export type ContextMethod = (typeof CONTEXT_METHODS)[number];

export const CONTEXT_CONFIDENCES = ["high", "medium", "low", "unknown"] as const;
export type ContextConfidence = (typeof CONTEXT_CONFIDENCES)[number];

export const REMEDIATION_ACTIONS = [
  "upgrade_dependency",
  "patch_code",
  "change_config",
  "rotate_secret",
  "compensating_control",
  "investigate",
  "other",
] as const;
export type RemediationAction = (typeof REMEDIATION_ACTIONS)[number];

export const REMEDIATION_STATUSES = ["proposed", "accepted", "in_progress", "completed", "rejected"] as const;
export type RemediationStatus = (typeof REMEDIATION_STATUSES)[number];

export const EFFORT_ESTIMATES = ["trivial", "small", "medium", "large", "unknown"] as const;
export type EffortEstimate = (typeof EFFORT_ESTIMATES)[number];

export const BREAKING_RISKS = ["low", "medium", "high", "unknown"] as const;
export type BreakingRisk = (typeof BREAKING_RISKS)[number];

export const FEEDBACK_KINDS = [
  "triage_status",
  "false_positive",
  "risk_accepted",
  "duplicate",
  "merge",
  "split",
  "verification_verified",
  "verification_failed",
  "verification_blocked",
  "reopen",
  "regression",
  "acceptance_expired",
  "link_dismissed",
  "plan_status",
] as const;
export type FeedbackKind = (typeof FEEDBACK_KINDS)[number];

export const FACTOR_KEYS = [
  "severity",
  "confidence",
  "exploitability.kev",
  "exploitability.epss",
  "exposure",
  "reachability",
  "environment",
  "criticality",
  "fix",
  "lifecycle",
  "time_sensitivity",
  "detector_trust",
] as const;
export type FactorKey = (typeof FACTOR_KEYS)[number];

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
  if (v === "unrated" || v === "unknown" || v === "unscored" || v === "") return "unscored";
  if (isSeverity(v)) return v;
  return "unscored";
}

export function isPriorityLane(value: string): value is PriorityLane {
  return (PRIORITY_LANES as readonly string[]).includes(value);
}
