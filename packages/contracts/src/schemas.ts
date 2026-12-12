import { z } from "zod";
import {
  FINDING_STATUSES,
  LINK_STATES,
  RUN_STATUSES,
  SEVERITIES,
  TARGET_KINDS,
  VERIFICATION_METHODS,
  VERIFICATION_STATUSES,
  API_SCOPES,
} from "./enums";

export const LooseRecordSchema = z.record(z.string(), z.unknown());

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
  severity: SeveritySchema.default("info"),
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
});

export const IngestRunSchema = z.object({
  external_id: z.string().min(1).max(300),
  source_ref: z.string().max(1000).optional(),
  status: RunStatusSchema.default("complete"),
  started_at: z.string().max(100).optional(),
  completed_at: z.string().max(100).optional(),
  scope: z.array(z.string().max(4000)).max(2000).optional(),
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
  })
  .refine((v) => v.status !== undefined || v.verification_status !== undefined || v.note !== undefined, {
    message: "Provide status, verification_status or note",
  });

export const VerificationCreateSchema = z.object({
  result: z.enum(["verified", "failed", "blocked"]),
  method: VerificationMethodSchema.default("manual"),
  note: z.string().max(20_000).optional(),
  evidence: LooseRecordSchema.optional(),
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
});

export const TargetUpdateSchema = z.object({
  name: z.string().min(1).max(300).optional(),
  kind: TargetKindSchema.optional(),
  external_ref: z.string().max(4000).nullable().optional(),
  description: z.string().max(8000).nullable().optional(),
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
