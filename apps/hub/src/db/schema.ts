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
  BreakingRisk,
  ContextConfidence,
  DependencyScope,
  DetectionState,
  EffortEstimate,
  ExposureLevel,
  FindingStatus,
  LifecycleBucket,
  LinkState,
  PriorityLane,
  ReachabilityState,
  RemediationAction,
  RemediationStatus,
  RunStatus,
  Severity,
  TargetCriticality,
  TargetEnvironment,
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
    criticality: text("criticality").$type<TargetCriticality>().notNull().default("unknown"),
    owner: text("owner"),
    environment: text("environment").$type<TargetEnvironment>().notNull().default("unknown"),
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
    coverage: jsonb("coverage").$type<JsonRecord>(),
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
    identityVersion: integer("identity_version").notNull().default(1),
    vulnerabilityId: uuid("vulnerability_id").notNull(),
    sourceFingerprint: text("source_fingerprint"),
    sourceId: text("source_id"),
    title: text("title").notNull(),
    description: text("description").notNull().default(""),
    rootCause: text("root_cause"),
    intendedBehavior: text("intended_behavior"),
    impact: text("impact"),
    category: text("category"),
    cwe: text("cwe").array().$type<string[]>().notNull().default([]),
    advisoryIds: text("advisory_ids").array().$type<string[]>().notNull().default([]),
    ruleId: text("rule_id"),
    fix: jsonb("fix").$type<JsonRecord>(),
    severity: text("severity").$type<Severity>().notNull().default("info"),
    confidence: text("confidence"),
    status: text("status").$type<FindingStatus>().notNull().default("open"),
    statusSource: text("status_source").$type<"ingest" | "hub">().notNull().default("ingest"),
    verificationStatus: text("verification_status").$type<VerificationStatus>().notNull().default("not_assessed"),
    verificationSource: text("verification_source").$type<"ingest" | "hub">().notNull().default("ingest"),
    detectionState: text("detection_state").$type<DetectionState>().notNull().default("detected"),
    notDetectedSince: timestamp("not_detected_since", { withTimezone: true }),
    riskAcceptedUntil: timestamp("risk_accepted_until", { withTimezone: true }),
    riskAcceptedReason: text("risk_accepted_reason"),
    riskAcceptedBy: text("risk_accepted_by"),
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

export const vulnerabilities = pgTable(
  "vulnerabilities",
  {
    id: uuid("id").primaryKey(),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => campaigns.id, { onDelete: "restrict" }),
    identityHash: text("identity_hash").notNull(),
    identityVersion: integer("identity_version").notNull().default(1),
    title: text("title").notNull(),
    summary: text("summary"),
    primaryCwe: text("primary_cwe"),
    cwe: text("cwe").array().$type<string[]>().notNull().default([]),
    location: jsonb("location").$type<JsonRecord>(),
    subjectKey: text("subject_key"),
    mergedIntoId: uuid("merged_into_id"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("vulnerabilities_identity_idx").on(table.targetId, table.campaignId, table.identityHash),
    index("vulnerabilities_scope_idx").on(table.targetId, table.campaignId),
    index("vulnerabilities_cwe_idx").on(table.primaryCwe),
    index("vulnerabilities_merged_idx").on(table.mergedIntoId),
  ],
);

export const decisionPackets = pgTable(
  "decision_packets",
  {
    vulnerabilityId: uuid("vulnerability_id")
      .primaryKey()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    policyId: text("policy_id").notNull(),
    policyVersion: integer("policy_version").notNull(),
    lane: text("lane").$type<PriorityLane>().notNull(),
    rankScore: doublePrecision("rank_score").notNull().default(0),
    matchedRule: text("matched_rule").notNull(),
    factors: jsonb("factors").$type<JsonRecord>().notNull(),
    lifecycle: text("lifecycle").$type<LifecycleBucket>().notNull(),
    confidence: text("confidence").$type<ContextConfidence>().notNull(),
    owner: text("owner"),
    dueAt: timestamp("due_at", { withTimezone: true }),
    recommendedAction: jsonb("recommended_action").$type<JsonRecord>().notNull(),
    explanation: jsonb("explanation").$type<string[]>().notNull().default([]),
    computedAt: timestamp("computed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("decision_packets_lane_idx").on(table.lane, table.rankScore),
    index("decision_packets_owner_idx").on(table.owner),
    index("decision_packets_due_idx").on(table.dueAt),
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
    coverageOk: boolean("coverage_ok"),
    force: boolean("force").notNull().default(false),
    reason: text("reason"),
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

export const intelIndicators = pgTable(
  "intel_indicators",
  {
    identifierType: text("identifier_type").$type<"cve" | "ghsa" | "osv" | "other">().notNull(),
    identifier: text("identifier").notNull(),
    source: text("source").$type<"kev" | "epss" | "osv" | "nvd" | "other">().notNull(),
    data: jsonb("data").$type<JsonRecord>().notNull(),
    asOfDate: text("as_of_date"),
    fetchedAt: timestamp("fetched_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    primaryKey({ columns: [table.identifierType, table.identifier, table.source] }),
    index("intel_indicators_identifier_idx").on(table.identifier),
  ],
);

export const intelSyncs = pgTable("intel_syncs", {
  source: text("source").primaryKey(),
  lastSuccessAt: timestamp("last_success_at", { withTimezone: true }).notNull(),
  asOfDate: text("as_of_date"),
  recordCount: integer("record_count").notNull().default(0),
  lastError: text("last_error"),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const vulnerabilityAliases = pgTable(
  "vulnerability_aliases",
  {
    id: uuid("id").primaryKey(),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => campaigns.id, { onDelete: "restrict" }),
    tool: text("tool").notNull(),
    aliasKey: text("alias_key").notNull(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    uniqueIndex("vulnerability_aliases_key_idx").on(table.targetId, table.campaignId, table.tool, table.aliasKey),
    index("vulnerability_aliases_vuln_idx").on(table.vulnerabilityId),
  ],
);

export const vulnerabilityEvents = pgTable(
  "vulnerability_events",
  {
    id: uuid("id").primaryKey(),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    kind: text("kind").notNull(),
    actorType: text("actor_type").$type<"user" | "token" | "system">().notNull(),
    actorId: text("actor_id"),
    actorLabel: text("actor_label"),
    note: text("note"),
    metadata: jsonb("metadata").$type<JsonRecord>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("vulnerability_events_vuln_idx").on(table.vulnerabilityId, table.createdAt)],
);

export const runCoverage = pgTable(
  "run_coverage",
  {
    runId: uuid("run_id")
      .notNull()
      .references(() => runs.id, { onDelete: "cascade" }),
    subjectKind: text("subject_kind").notNull(),
    subjectKey: text("subject_key").notNull(),
    matchMode: text("match_mode").$type<"exact" | "prefix">().notNull().default("exact"),
    source: text("source").$type<"declared" | "inferred" | "unknown">().notNull().default("declared"),
    label: text("label"),
    metadata: jsonb("metadata").$type<JsonRecord>(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    primaryKey({ columns: [table.runId, table.subjectKind, table.subjectKey, table.matchMode] }),
    index("run_coverage_subject_idx").on(table.subjectKind, table.subjectKey),
  ],
);

export const vulnerabilityContext = pgTable("vulnerability_context", {
  vulnerabilityId: uuid("vulnerability_id")
    .primaryKey()
    .references(() => vulnerabilities.id, { onDelete: "cascade" }),
  exposure: text("exposure").$type<ExposureLevel>().notNull().default("unknown"),
  environment: text("environment").$type<TargetEnvironment>(),
  reachability: text("reachability").$type<ReachabilityState>().notNull().default("unknown"),
  dependencyScope: text("dependency_scope").$type<DependencyScope>().notNull().default("unknown"),
  method: text("method").$type<"manual" | "import" | "lockfile" | "call_graph" | "runtime_agent" | "tool" | "other">().notNull().default("manual"),
  source: text("source").notNull().default("manual"),
  confidence: text("confidence").$type<ContextConfidence>().notNull().default("unknown"),
  coverage: jsonb("coverage").$type<JsonRecord>(),
  note: text("note"),
  updatedByType: text("updated_by_type"),
  updatedById: text("updated_by_id"),
  updatedByLabel: text("updated_by_label"),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export const remediationPlans = pgTable(
  "remediation_plans",
  {
    id: uuid("id").primaryKey(),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    findingId: uuid("finding_id").references(() => findings.id, { onDelete: "set null" }),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    actionType: text("action_type").$type<RemediationAction>().notNull(),
    status: text("status").$type<RemediationStatus>().notNull().default("proposed"),
    summary: text("summary").notNull(),
    action: jsonb("action").$type<JsonRecord>().notNull(),
    validation: jsonb("validation").$type<JsonRecord>(),
    rollback: jsonb("rollback").$type<JsonRecord>(),
    estimatedEffort: text("estimated_effort").$type<EffortEstimate>().notNull().default("unknown"),
    breakingRisk: text("breaking_risk").$type<BreakingRisk>().notNull().default("unknown"),
    owner: text("owner"),
    actualEffortMinutes: integer("actual_effort_minutes"),
    createdByType: text("created_by_type"),
    createdById: text("created_by_id"),
    createdByLabel: text("created_by_label"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("remediation_plans_vuln_idx").on(table.vulnerabilityId),
    index("remediation_plans_status_idx").on(table.status),
  ],
);

export const feedbackEvents = pgTable(
  "feedback_events",
  {
    id: uuid("id").primaryKey(),
    vulnerabilityId: uuid("vulnerability_id").references(() => vulnerabilities.id, { onDelete: "set null" }),
    findingId: uuid("finding_id").references(() => findings.id, { onDelete: "set null" }),
    kind: text("kind").notNull(),
    actorType: text("actor_type").$type<"user" | "token" | "system">().notNull(),
    actorId: text("actor_id"),
    actorLabel: text("actor_label"),
    payload: jsonb("payload").$type<JsonRecord>().notNull().default({}),
    dedupeKey: text("dedupe_key").unique(),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("feedback_vuln_idx").on(table.vulnerabilityId, table.createdAt),
    index("feedback_finding_idx").on(table.findingId),
    index("feedback_kind_idx").on(table.kind, table.createdAt),
  ],
);

export const decisionPacketHistory = pgTable(
  "decision_packet_history",
  {
    id: uuid("id").primaryKey(),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    policyId: text("policy_id").notNull(),
    policyVersion: integer("policy_version").notNull(),
    lane: text("lane").notNull(),
    rankScore: doublePrecision("rank_score").notNull(),
    factors: jsonb("factors").$type<JsonRecord>().notNull(),
    lifecycle: text("lifecycle").notNull(),
    confidence: text("confidence").notNull(),
    computedAt: timestamp("computed_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("packet_history_vuln_idx").on(table.vulnerabilityId, table.computedAt),
    index("packet_history_policy_idx").on(table.policyVersion, table.computedAt),
  ],
);

export const rootCauseClusters = pgTable(
  "root_cause_clusters",
  {
    id: uuid("id").primaryKey(),
    targetId: uuid("target_id")
      .notNull()
      .references(() => targets.id, { onDelete: "cascade" }),
    campaignId: uuid("campaign_id")
      .notNull()
      .references(() => campaigns.id, { onDelete: "restrict" }),
    title: text("title").notNull(),
    weaknessCwe: text("weakness_cwe"),
    owner: text("owner"),
    createdByType: text("created_by_type"),
    createdById: text("created_by_id"),
    createdByLabel: text("created_by_label"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [index("root_cause_clusters_scope_idx").on(table.targetId, table.campaignId)],
);

export const rootCauseClusterVulnerabilities = pgTable(
  "root_cause_cluster_vulnerabilities",
  {
    clusterId: uuid("cluster_id")
      .notNull()
      .references(() => rootCauseClusters.id, { onDelete: "cascade" }),
    vulnerabilityId: uuid("vulnerability_id")
      .notNull()
      .references(() => vulnerabilities.id, { onDelete: "cascade" }),
    addedAt: timestamp("added_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [primaryKey({ columns: [table.clusterId, table.vulnerabilityId] })],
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
