import {
  boolean,
  doublePrecision,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  text,
  timestamp,
  uniqueIndex,
  uuid,
} from "drizzle-orm/pg-core";
import type {
  ApiScope,
  DetectionState,
  FindingStatus,
  LinkState,
  RunStatus,
  Severity,
  TargetKind,
  VerificationStatus,
} from "@secure-hub/contracts";

export type JsonRecord = Record<string, unknown>;

export const users = pgTable("users", {
  id: uuid("id").primaryKey(),
  email: text("email").notNull().unique(),
  passwordHash: text("password_hash").notNull(),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const apiTokens = pgTable("api_tokens", {
  id: uuid("id").primaryKey(),
  name: text("name").notNull(),
  prefix: text("prefix").notNull(),
  tokenHash: text("token_hash").notNull().unique(),
  scopes: text("scopes").array().$type<ApiScope[]>().notNull().default(["read", "ingest", "write"]),
  createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  lastUsedAt: timestamp("last_used_at", { withTimezone: true }),
  revokedAt: timestamp("revoked_at", { withTimezone: true }),
});

export const targets = pgTable(
  "targets",
  {
    id: uuid("id").primaryKey(),
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    kind: text("kind").$type<TargetKind>().notNull().default("other"),
    externalRef: text("external_ref"),
    description: text("description"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("targets_slug_idx").on(table.slug)],
);

export const labels = pgTable(
  "labels",
  {
    id: uuid("id").primaryKey(),
    name: text("name").notNull(),
    color: text("color"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("labels_name_idx").on(table.name)],
);

export const targetLabels = pgTable(
  "target_labels",
  {
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    labelId: uuid("label_id")
      .notNull()
      .references(() => labels.id, { onDelete: "cascade" }),
  },
  (table) => [primaryKey({ columns: [table.targetId, table.labelId] })],
);

export const campaigns = pgTable(
  "campaigns",
  {
    id: uuid("id").primaryKey(),
    slug: text("slug").notNull(),
    name: text("name").notNull(),
    description: text("description"),
    isDefault: boolean("is_default").notNull().default(false),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [uniqueIndex("campaigns_slug_idx").on(table.slug)],
);

export const runs = pgTable(
  "runs",
  {
    id: uuid("id").primaryKey(),
    tool: text("tool").notNull(),
    toolVersion: text("tool_version"),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => campaigns.id, { onDelete: "restrict" }),
    externalId: text("external_id").notNull(),
    sourceRef: text("source_ref"),
    status: text("status").$type<RunStatus>().notNull().default("complete"),
    startedAt: timestamp("started_at", { withTimezone: true }),
    completedAt: timestamp("completed_at", { withTimezone: true }),
    scope: jsonb("scope").$type<string[]>(),
    summary: jsonb("summary").$type<JsonRecord>(),
    metadata: jsonb("metadata").$type<JsonRecord>(),
    error: text("error"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("runs_external_idx").on(table.tool, table.targetId, table.campaignId, table.externalId),
    index("runs_target_idx").on(table.targetId, table.campaignId),
    index("runs_created_idx").on(table.createdAt),
  ],
);

export const findings = pgTable(
  "findings",
  {
    id: uuid("id").primaryKey(),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => campaigns.id, { onDelete: "restrict" }),
    tool: text("tool").notNull(),
    identityHash: text("identity_hash").notNull(),
    sourceFingerprint: text("source_fingerprint"),
    sourceId: text("source_id"),
    title: text("title").notNull(),
    description: text("description").notNull().default(""),
    rootCause: text("root_cause"),
    intendedBehavior: text("intended_behavior"),
    impact: text("impact"),
    category: text("category"),
    cwe: text("cwe").array().$type<string[]>().notNull().default([]),
    severity: text("severity").$type<Severity>().notNull().default("info"),
    confidence: text("confidence"),
    status: text("status").$type<FindingStatus>().notNull().default("open"),
    statusSource: text("status_source").$type<"ingest" | "hub">().notNull().default("ingest"),
    verificationStatus: text("verification_status").$type<VerificationStatus>().notNull().default("not_assessed"),
    verificationSource: text("verification_source").$type<"ingest" | "hub">().notNull().default("ingest"),
    detectionState: text("detection_state").$type<DetectionState>().notNull().default("detected"),
    notDetectedSince: timestamp("not_detected_since", { withTimezone: true }),
    firstSeenRunId: uuid("first_seen_run_id").references(() => runs.id, { onDelete: "set null" }),
    lastSeenRunId: uuid("last_seen_run_id").references(() => runs.id, { onDelete: "set null" }),
    lastSeenAt: timestamp("last_seen_at", { withTimezone: true }),
    location: jsonb("location").$type<JsonRecord>(),
    assets: jsonb("assets").$type<JsonRecord[]>(),
    evidence: jsonb("evidence").$type<JsonRecord>(),
    execution: jsonb("execution").$type<JsonRecord>(),
    remediation: jsonb("remediation").$type<JsonRecord>(),
    conditions: jsonb("conditions").$type<JsonRecord[]>(),
    severityDetail: jsonb("severity_detail").$type<JsonRecord>(),
    sourceVerdict: text("source_verdict"),
    sourceMetadata: jsonb("source_metadata").$type<JsonRecord>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("findings_identity_idx").on(table.targetId, table.campaignId, table.identityHash),
    index("findings_scope_idx").on(table.targetId, table.campaignId, table.status),
    index("findings_severity_idx").on(table.severity),
    index("findings_verification_idx").on(table.verificationStatus),
    index("findings_tool_idx").on(table.tool),
    index("findings_last_seen_idx").on(table.lastSeenAt),
  ],
);

export const findingOccurrences = pgTable(
  "finding_occurrences",
  {
    id: uuid("id").primaryKey(),
    findingId: uuid("finding_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    runId: uuid("run_id")
      .notNull()
      .references(() => runs.id, { onDelete: "cascade" }),
    sourceId: text("source_id").notNull(),
    detected: boolean("detected").notNull().default(true),
    raw: jsonb("raw").$type<unknown>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("occurrences_run_source_idx").on(table.runId, table.sourceId),
    index("occurrences_finding_idx").on(table.findingId),
  ],
);

export const findingEvents = pgTable(
  "finding_events",
  {
    id: uuid("id").primaryKey(),
    findingId: uuid("finding_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    actorType: text("actor_type").$type<"user" | "token" | "system">().notNull(),
    actorId: text("actor_id"),
    actorLabel: text("actor_label"),
    fromStatus: text("from_status"),
    toStatus: text("to_status"),
    fromVerification: text("from_verification"),
    toVerification: text("to_verification"),
    note: text("note"),
    metadata: jsonb("metadata").$type<JsonRecord>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("events_finding_idx").on(table.findingId, table.createdAt)],
);

export const findingVerifications = pgTable(
  "finding_verifications",
  {
    id: uuid("id").primaryKey(),
    findingId: uuid("finding_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    runId: uuid("run_id").references(() => runs.id, { onDelete: "set null" }),
    result: text("result").$type<"verified" | "failed" | "blocked">().notNull(),
    method: text("method").notNull(),
    note: text("note"),
    evidence: jsonb("evidence").$type<JsonRecord>(),
    actorType: text("actor_type").$type<"user" | "token" | "system">().notNull(),
    actorId: text("actor_id"),
    actorLabel: text("actor_label"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("verifications_finding_idx").on(table.findingId, table.createdAt)],
);

export const findingLinks = pgTable(
  "finding_links",
  {
    id: uuid("id").primaryKey(),
    findingAId: uuid("finding_a_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    findingBId: uuid("finding_b_id")
      .notNull()
      .references(() => findings.id, { onDelete: "cascade" }),
    kind: text("kind").$type<"probable_duplicate" | "manual">().notNull().default("probable_duplicate"),
    state: text("state").$type<LinkState>().notNull().default("suggested"),
    score: doublePrecision("score").notNull().default(0),
    reasons: jsonb("reasons").$type<string[]>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    decidedAt: timestamp("decided_at", { withTimezone: true }),
    decidedBy: text("decided_by"),
  },
  (table) => [
    uniqueIndex("links_pair_idx").on(table.findingAId, table.findingBId),
    index("links_a_idx").on(table.findingAId),
    index("links_b_idx").on(table.findingBId),
  ],
);

export const appSettings = pgTable("app_settings", {
  key: text("key").primaryKey(),
  value: jsonb("value").$type<unknown>().notNull(),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const runArtifacts = pgTable(
  "run_artifacts",
  {
    id: uuid("id").primaryKey(),
    runId: uuid("run_id")
      .notNull()
      .references(() => runs.id, { onDelete: "cascade" }),
    filename: text("filename").notNull(),
    contentType: text("content_type").notNull().default("text/plain; charset=utf-8"),
    size: integer("size").notNull(),
    kind: text("kind")
      .$type<"findings" | "sarif" | "report" | "baseline" | "coverage" | "other">()
      .notNull()
      .default("other"),
    content: text("content").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("run_artifacts_run_idx").on(table.runId, table.createdAt)],
);
