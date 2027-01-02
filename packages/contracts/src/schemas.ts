import { z } from "zod";
import {
  BREAKING_RISKS,
  CONTEXT_CONFIDENCES,
  CONTEXT_METHODS,
  DEPENDENCY_SCOPES,
  EFFORT_ESTIMATES,
  EXPOSURE_LEVELS,
  FINDING_STATUSES,
  LINK_STATES,
  PRIORITY_LANES,
  REACHABILITY_STATES,
  REMEDIATION_ACTIONS,
  REMEDIATION_STATUSES,
  RUN_STATUSES,
  SEVERITIES,
  TARGET_CRITICALITIES,
  TARGET_ENVIRONMENTS,
  TARGET_KINDS,
  VERIFICATION_METHODS,
  VERIFICATION_STATUSES,
  API_SCOPES,
} from "./enums";
import { RunCoverageSchema } from "./coverage";

export const LooseRecordSchema = z.record(z.string(), z.unknown());

export const FixSchema = z.object({
  available: z.boolean().optional(),
  versions: z.array(z.string().max(200)).max(50).optional(),
  package: z.string().max(300).optional(),
  ecosystem: z.string().max(100).optional(),
  purl: z.string().max(500).optional(),
  notes: z.string().max(4000).optional(),
});

export const TargetCriticalitySchema = z.enum(TARGET_CRITICALITIES);
export const TargetEnvironmentSchema = z.enum(TARGET_ENVIRONMENTS);
export const PriorityLaneSchema = z.enum(PRIORITY_LANES);
export const ExposureLevelSchema = z.enum(EXPOSURE_LEVELS);
export const ReachabilityStateSchema = z.enum(REACHABILITY_STATES);
export const DependencyScopeSchema = z.enum(DEPENDENCY_SCOPES);
export const ContextConfidenceSchema = z.enum(CONTEXT_CONFIDENCES);
export const ContextMethodSchema = z.enum(CONTEXT_METHODS);
export const RemediationActionSchema = z.enum(REMEDIATION_ACTIONS);
export const RemediationStatusSchema = z.enum(REMEDIATION_STATUSES);
export const EffortEstimateSchema = z.enum(EFFORT_ESTIMATES);
export const BreakingRiskSchema = z.enum(BREAKING_RISKS);

export const SeveritySchema = z.enum(SEVERITIES);
export const FindingStatusSchema = z.enum(FINDING_STATUSES);
export const VerificationStatusSchema = z.enum(VERIFICATION_STATUSES);
export const RunStatusSchema = z.enum(RUN_STATUSES);
export const TargetKindSchema = z.enum(TARGET_KINDS);
export const LinkStateSchema = z.enum(LINK_STATES);
export const VerificationMethodSchema = z.enum(VERIFICATION_METHODS);
export const ApiScopeSchema = z.enum(API_SCOPES);

export const TargetSlugSchema = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:-]*$/, "Target slug may contain letters, digits, dot, underscore, colon and dash");

export const CampaignSlugSchema = z
  .string()
  .min(1)
  .max(200)
  .regex(/^[A-Za-z0-9][A-Za-z0-9._:/-]*$/, "Campaign slug may contain letters, digits, dot, underscore, colon, dash and slash");

export const LabelNameSchema = z.string().min(1).max(200);

export const AssetSchema = z.object({
  kind: z.enum(["url", "domain", "ip", "host", "app", "other"]).default("other"),
  value: z.string().min(1).max(4000),
  label: z.string().max(1000).optional(),
});

export const LocationSchema = z
  .object({
    kind: z.enum(["source", "url", "asset", "host", "other"]).default("other"),
    file: z.string().max(4000).optional(),
    line: z.number().int().positive().max(100_000_000).optional(),
    column: z.number().int().positive().max(10_000_000).optional(),
    url: z.string().max(8000).optional(),
    asset: z.string().max(4000).optional(),
    description: z.string().max(8000).optional(),
  })
  .passthrough();

export const CanonicalFindingSchema = z.object({
  source_id: z.string().min(1).max(1000).optional(),
  source_fingerprint: z.string().min(1).max(4000).optional(),
  title: z.string().min(1).max(2000),
  description: z.string().max(200_000).default(""),
  root_cause: z.string().max(100_000).optional(),
  intended_behavior: z.string().max(100_000).optional(),
  impact: z.string().max(100_000).optional(),
  category: z.string().max(300).optional(),
  cwe: z.array(z.string().max(100)).max(100).optional(),
  advisory_ids: z.array(z.string().max(100)).max(100).optional(),
  rule_id: z.string().max(300).optional(),
  fix: FixSchema.optional(),
  severity: SeveritySchema.default("unscored"),
  confidence: z.string().max(200).optional(),
  status_hint: FindingStatusSchema.optional(),
  verification_hint: VerificationStatusSchema.optional(),
  location: LocationSchema.optional(),
  assets: z.array(AssetSchema).max(100).optional(),
  evidence: LooseRecordSchema.optional(),
  execution: LooseRecordSchema.optional(),
  remediation: LooseRecordSchema.optional(),
  conditions: z.array(LooseRecordSchema).max(200).optional(),
  severity_detail: LooseRecordSchema.optional(),
  source_verdict: z.string().max(200).optional(),
  source_metadata: LooseRecordSchema.optional(),
  raw: z.unknown().optional(),
});

export const IngestTargetSchema = z.object({
  slug: TargetSlugSchema,
  create: z.boolean().optional(),
  name: z.string().min(1).max(300).optional(),
  kind: TargetKindSchema.optional(),
  external_ref: z.string().max(4000).optional(),
  description: z.string().max(8000).optional(),
  labels: z.array(LabelNameSchema).max(100).optional(),
  criticality: TargetCriticalitySchema.optional(),
  owner: z.string().max(300).optional(),
  environment: TargetEnvironmentSchema.optional(),
});

export const IngestRunSchema = z.object({
  external_id: z.string().min(1).max(300),
  source_ref: z.string().max(1000).optional(),
  status: RunStatusSchema.default("complete"),
  started_at: z.string().max(100).optional(),
  completed_at: z.string().max(100).optional(),
  scope: z.array(z.string().max(4000)).max(2000).optional(),
  coverage: RunCoverageSchema.optional(),
  summary: LooseRecordSchema.optional(),
  error: z.string().max(8000).optional(),
});

export const IngestEnvelopeSchema = z.object({
  tool: z.string().min(1).max(200),
  tool_version: z.string().max(200).optional(),
  target: IngestTargetSchema,
  campaign: CampaignSlugSchema.default("main"),
  campaign_create: z.boolean().optional(),
  run: IngestRunSchema,
  findings: z.array(CanonicalFindingSchema).max(5000).default([]),
  not_detected_fingerprints: z.array(z.string().max(4000)).max(5000).optional(),
  metadata: LooseRecordSchema.optional(),
});

export const LoginSchema = z.object({
  email: z.string().min(1).max(300),
  password: z.string().min(1).max(1000),
});

export const TokenCreateSchema = z.object({
  name: z.string().min(1).max(200),
  scopes: z.array(ApiScopeSchema).min(1).max(3).default(["read", "ingest", "write"]),
});

export const FindingUpdateSchema = z
  .object({
    status: FindingStatusSchema.optional(),
    verification_status: VerificationStatusSchema.optional(),
    note: z.string().max(10_000).optional(),
    risk_accepted_until: z.string().max(100).optional(),
    risk_accepted_reason: z.string().max(4000).optional(),
  })
  .refine(
    (v) =>
      v.status !== undefined ||
      v.verification_status !== undefined ||
      v.note !== undefined ||
      v.risk_accepted_until !== undefined ||
      v.risk_accepted_reason !== undefined,
    { message: "Provide status, verification_status, note or risk acceptance fields" },
  );

export const VerificationCreateSchema = z
  .object({
    result: z.enum(["verified", "failed", "blocked"]),
    method: VerificationMethodSchema.default("manual"),
    note: z.string().max(20_000).optional(),
    evidence: LooseRecordSchema.optional(),
    run_id: z.string().uuid().optional(),
    force: z.boolean().optional(),
    reason: z.string().max(4000).optional(),
  })
  .refine((v) => !v.force || (v.reason !== undefined && v.reason.trim().length > 0), {
    message: "force requires a non-empty reason",
  });

export const NoteCreateSchema = z.object({
  note: z.string().min(1).max(20_000),
});

export const TargetCreateSchema = z.object({
  slug: TargetSlugSchema,
  name: z.string().min(1).max(300),
  kind: TargetKindSchema.default("other"),
  external_ref: z.string().max(4000).optional(),
  description: z.string().max(8000).optional(),
  labels: z.array(LabelNameSchema).max(100).optional(),
  criticality: TargetCriticalitySchema.default("unknown"),
  owner: z.string().max(300).optional(),
  environment: TargetEnvironmentSchema.default("unknown"),
});

export const TargetUpdateSchema = z.object({
  name: z.string().min(1).max(300).optional(),
  kind: TargetKindSchema.optional(),
  external_ref: z.string().max(4000).nullable().optional(),
  description: z.string().max(8000).nullable().optional(),
  criticality: TargetCriticalitySchema.optional(),
  owner: z.string().max(300).nullable().optional(),
  environment: TargetEnvironmentSchema.optional(),
});

export const CampaignCreateSchema = z.object({
  slug: CampaignSlugSchema,
  name: z.string().min(1).max(300),
  description: z.string().max(8000).optional(),
});

export const CampaignUpdateSchema = z.object({
  name: z.string().min(1).max(300).optional(),
  description: z.string().max(8000).nullable().optional(),
});

export const LabelCreateSchema = z.object({
  name: LabelNameSchema,
  color: z.string().max(30).optional(),
});

export const LabelUpdateSchema = z.object({
  name: LabelNameSchema.optional(),
  color: z.string().max(30).nullable().optional(),
});

export const LinkDecisionSchema = z.object({
  decision: z.enum(["accept", "dismiss"]),
});

export const VulnerabilityContextSchema = z
  .object({
    exposure: ExposureLevelSchema.optional(),
    environment: TargetEnvironmentSchema.optional(),
    reachability: ReachabilityStateSchema.optional(),
    dependency_scope: DependencyScopeSchema.optional(),
    method: ContextMethodSchema.default("manual"),
    source: z.string().max(300).default("manual"),
    confidence: ContextConfidenceSchema.default("unknown"),
    coverage: LooseRecordSchema.optional(),
    note: z.string().max(4000).optional(),
  })
  .refine(
    (v) =>
      v.exposure !== undefined ||
      v.environment !== undefined ||
      v.reachability !== undefined ||
      v.dependency_scope !== undefined ||
      v.note !== undefined,
    { message: "Provide at least one context field" },
  );

export const MergeVulnerabilitySchema = z.object({
  other_vulnerability_id: z.string().uuid(),
  note: z.string().max(4000).optional(),
});

export const SplitVulnerabilitySchema = z.object({
  finding_ids: z.array(z.string().uuid()).min(1).max(500),
  note: z.string().max(4000).optional(),
});

export const RemediationPlanCreateSchema = z.object({
  action_type: RemediationActionSchema.optional(),
  summary: z.string().min(1).max(2000).optional(),
  action: LooseRecordSchema.optional(),
  validation: LooseRecordSchema.optional(),
  rollback: LooseRecordSchema.optional(),
  estimated_effort: EffortEstimateSchema.default("unknown"),
  breaking_risk: BreakingRiskSchema.default("unknown"),
  owner: z.string().max(300).optional(),
});

export const RemediationPlanUpdateSchema = z
  .object({
    status: RemediationStatusSchema.optional(),
    summary: z.string().min(1).max(2000).optional(),
    action: LooseRecordSchema.optional(),
    validation: LooseRecordSchema.optional(),
    rollback: LooseRecordSchema.optional(),
    estimated_effort: EffortEstimateSchema.optional(),
    breaking_risk: BreakingRiskSchema.optional(),
    owner: z.string().max(300).nullable().optional(),
    actual_effort_minutes: z.number().int().min(0).max(1_000_000).optional(),
    note: z.string().max(4000).optional(),
  })
  .refine((v) => Object.keys(v).length > 0, { message: "Provide at least one update field" });

export const ClusterCreateSchema = z.object({
  target: TargetSlugSchema,
  campaign: CampaignSlugSchema.default("main"),
  title: z.string().min(1).max(500),
  weakness_cwe: z.string().max(100).optional(),
  owner: z.string().max(300).optional(),
});

export const ClusterUpdateSchema = z.object({
  title: z.string().min(1).max(500).optional(),
  weakness_cwe: z.string().max(100).nullable().optional(),
  owner: z.string().max(300).nullable().optional(),
});

export const ClusterMembersSchema = z.object({
  vulnerability_ids: z.array(z.string().uuid()).min(1).max(500),
});

export const QueueQuerySchema = z.object({
  campaign: z.string().max(200).default("main"),
  target: z.string().max(200).optional(),
  label: z.array(z.string().max(200)).max(50).optional(),
  lane: z.array(PriorityLaneSchema).max(10).optional(),
  owner: z.string().max(300).optional(),
  criticality: TargetCriticalitySchema.optional(),
  environment: TargetEnvironmentSchema.optional(),
  include_accept: z.enum(["true", "false"]).optional(),
  page: z.coerce.number().int().positive().default(1),
  page_size: z.coerce.number().int().min(1).max(200).default(50),
});

export const FindingsQuerySchema = z.object({
  target: z.string().max(200).optional(),
  label: z.array(z.string().max(200)).max(50).optional(),
  campaign: z.string().max(200).optional(),
  status: z.array(FindingStatusSchema).max(20).optional(),
  verification: z.array(VerificationStatusSchema).max(20).optional(),
  severity: z.array(SeveritySchema).max(10).optional(),
  tool: z.string().max(200).optional(),
  q: z.string().max(500).optional(),
  detection: z.enum(["detected", "not_detected"]).optional(),
  has_links: z.enum(["true", "false"]).optional(),
  sort: z.enum(["severity", "last_seen", "first_seen", "title"]).default("severity"),
  page: z.coerce.number().int().positive().default(1),
  page_size: z.coerce.number().int().min(1).max(200).default(50),
});

export type CanonicalFindingInput = z.input<typeof CanonicalFindingSchema>;
export type CanonicalFinding = z.output<typeof CanonicalFindingSchema>;
export type IngestEnvelopeInput = z.input<typeof IngestEnvelopeSchema>;
export type IngestEnvelope = z.output<typeof IngestEnvelopeSchema>;
export type FindingsQuery = z.output<typeof FindingsQuerySchema>;
