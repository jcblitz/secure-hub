import {
  aggregateAdvisoryIds,
  aggregateConfidence,
  aggregateLifecycle,
  aggregateSeverity,
  aggregateTimeSensitivity,
  deriveFixMetadata,
  deriveFixState,
  extractAdvisoryIds,
  isSecretFinding,
  memberRuleKey,
  packetConfidence,
  type ContextConfidence,
  type DecisionFactors,
  type DecisionPolicy,
  type FactorFact,
  type FactorKey,
  type FixState,
  type TargetCriticality,
  type TargetEnvironment,
  type VulnerabilityMemberLike,
} from "@secure-hub/contracts";
import type { intelIndicators } from "@/db/schema";

export interface FactorMember extends VulnerabilityMemberLike {
  id?: string;
  tool?: string | null;
  ruleId?: string | null;
  advisoryIds?: string[] | null;
  riskAcceptedUntil?: Date | string | null;
}

export interface FactorTarget {
  criticality?: string | null;
  owner?: string | null;
  environment?: string | null;
  kind?: string | null;
}

export interface FactorContext {
  exposure?: string | null;
  environment?: string | null;
  reachability?: string | null;
  dependencyScope?: string | null;
  method?: string | null;
  source?: string | null;
  confidence?: string | null;
  updatedAt?: Date | string | null;
}

export interface FactorIntel {
  kev: Map<string, typeof intelIndicators.$inferSelect>;
  epss: Map<string, typeof intelIndicators.$inferSelect>;
  kevSync: { as_of_date?: string | null; last_success_at?: Date | string | null } | null;
  epssSync?: { as_of_date?: string | null; last_success_at?: Date | string | null } | null;
}

export interface TrustFact {
  bucket: "trusted" | "neutral" | "poor" | "unknown";
  known: boolean;
  source: string;
  as_of?: string;
  detail?: string;
  confidence?: ContextConfidence;
}

export type TrustResolver = (member: FactorMember) => TrustFact;

function isoDate(value: Date | string | null | undefined): string | undefined {
  if (!value) return undefined;
  if (value instanceof Date) return value.toISOString();
  return value;
}

function fact(
  bucket: string,
  input: Partial<Omit<FactorFact, "bucket">> = {},
): FactorFact {
  return {
    bucket,
    value: input.value,
    known: input.known ?? bucket !== "unknown",
    source: input.source ?? "unknown",
    as_of: input.as_of,
    confidence: input.confidence ?? "unknown",
    detail: input.detail,
  };
}

function labelValue(labels: string[], prefixes: string[]): { value: string; label: string } | null {
  for (const label of labels) {
    const lower = label.toLowerCase();
    for (const prefix of prefixes) {
      if (lower.startsWith(prefix)) {
        const value = label.slice(prefix.length).trim();
        if (value) return { value: value.toLowerCase(), label };
      }
    }
  }
  return null;
}

export function deriveFactors(input: {
  vulnerability: { id: string; title?: string | null };
  members: FactorMember[];
  target: FactorTarget;
  labels: string[];
  context: FactorContext | null;
  intel: FactorIntel;
  policy: DecisionPolicy;
  trust?: TrustResolver;
}): { factors: DecisionFactors; owner: string | null; trustBucket: string } {
  const { members, target, labels, context, intel, policy } = input;

  const severityAgg = aggregateSeverity(members);
  const severity = fact(severityAgg.severity, {
    value: severityAgg.severity,
    known: !severityAgg.unscored,
    source: "finding.severity_max",
    confidence: severityAgg.unscored ? "low" : "high",
    detail: severityAgg.unscored ? "No member finding has a scored severity" : undefined,
  });

  const sourceConfidence = aggregateConfidence(members);
  const trust: TrustResolver =
    input.trust ?? (() => ({ bucket: "unknown", known: false, source: "trust.not_available" }));
  const memberTrust = members.map((member) => trust(member));
  let trustBucket: "trusted" | "neutral" | "poor" | "unknown" = "unknown";
  if (memberTrust.some((entry) => entry.bucket === "poor")) trustBucket = "poor";
  else if (memberTrust.length && memberTrust.every((entry) => entry.bucket === "trusted")) trustBucket = "trusted";
  else if (memberTrust.some((entry) => entry.bucket === "neutral")) trustBucket = "neutral";
  const trustDetail = memberTrust
    .map((entry) => entry.detail)
    .filter(Boolean)
    .join("; ");
  const detectorTrust = fact(trustBucket, {
    value: trustBucket,
    known: trustBucket !== "unknown",
    source: memberTrust.find((entry) => entry.source)?.source ?? "trust.not_available",
    as_of: memberTrust.find((entry) => entry.as_of)?.as_of,
    detail: trustDetail || undefined,
  });

  const advisoryIds = aggregateAdvisoryIds(members);
  const cves = advisoryIds.filter((id) => /^CVE-\d{4}-\d{4,}$/i.test(id));

  const kevRows = cves.map((cve) => intel.kev.get(cve)).filter(Boolean) as Array<typeof intelIndicators.$inferSelect>;
  let kevFact: FactorFact;
  if (kevRows.length) {
    const first = kevRows[0]!;
    const data = first.data as Record<string, unknown>;
    kevFact = fact("yes", {
      value: true,
      known: true,
      source: "intel.kev",
      as_of: first.asOfDate ?? isoDate(first.fetchedAt),
      confidence: "high",
      detail: `KEV: ${kevRows.map((row) => row.identifier).join(", ")}${
        typeof data.date_added === "string" ? ` (added ${data.date_added})` : ""
      }${data.ransomware === "Known" ? "; known ransomware use" : ""}`,
    });
  } else if (cves.length && intel.kevSync) {
    kevFact = fact("no", {
      value: false,
      known: true,
      source: "intel.kev",
      as_of: intel.kevSync.as_of_date ?? isoDate(intel.kevSync.last_success_at)?.slice(0, 10),
      confidence: "medium",
      detail: `${cves.join(", ")} not present in KEV feed`,
    });
  } else {
    kevFact = fact("unknown", {
      value: null,
      known: false,
      source: "intel.kev",
      detail: cves.length ? "KEV feed not synced" : "No CVE advisory identifier on member findings",
    });
  }

  const epssRows = cves
    .map((cve) => intel.epss.get(cve))
    .filter(Boolean) as Array<typeof intelIndicators.$inferSelect>;
  let epssFact: FactorFact;
  if (epssRows.length) {
    let best: { row: typeof intelIndicators.$inferSelect; score: number; percentile?: number } | null = null;
    for (const row of epssRows) {
      const data = row.data as Record<string, unknown>;
      const score = typeof data.epss === "number" ? data.epss : Number(data.epss);
      if (!Number.isFinite(score)) continue;
      const percentile = typeof data.percentile === "number" ? data.percentile : Number(data.percentile);
      if (!best || score > best.score) {
        best = { row, score, percentile: Number.isFinite(percentile) ? percentile : undefined };
      }
    }
    if (best) {
      const bucket =
        best.score >= policy.buckets.epss_high
          ? "high"
          : best.score >= policy.buckets.epss_medium
            ? "medium"
            : "low";
      epssFact = fact(bucket, {
        value: best.score,
        known: true,
        source: "intel.epss",
        as_of: best.row.asOfDate ?? isoDate(best.row.fetchedAt),
        confidence: "medium",
        detail: `${best.row.identifier} EPSS ${best.score}${best.percentile !== undefined ? ` (percentile ${best.percentile})` : ""}`,
      });
    } else {
      epssFact = fact("unknown", { value: null, known: false, source: "intel.epss", detail: "No numeric EPSS score" });
    }
  } else {
    epssFact = fact("unknown", {
      value: null,
      known: false,
      source: "intel.epss",
      detail: cves.length ? "No EPSS row for member CVEs" : "No CVE advisory identifier on member findings",
    });
  }

  const contextExposure = context?.exposure && context.exposure !== "unknown" ? context.exposure : null;
  const exposureFact = fact(contextExposure ?? "unknown", {
    value: contextExposure,
    known: Boolean(contextExposure),
    source: contextExposure ? `context.${context?.source ?? "manual"}` : "context.none",
    as_of: isoDate(context?.updatedAt),
    confidence: (context?.confidence as ContextConfidence) ?? "unknown",
    detail: contextExposure ? `Context method ${context?.method ?? "unknown"}` : "No exposure context recorded",
  });

  const contextReachability =
    context?.reachability && context.reachability !== "unknown" ? context.reachability : null;
  const reachabilityFact = fact(contextReachability ?? "unknown", {
    value: contextReachability,
    known: Boolean(contextReachability),
    source: contextReachability ? `context.${context?.source ?? "manual"}` : "context.none",
    as_of: isoDate(context?.updatedAt),
    confidence: (context?.confidence as ContextConfidence) ?? "unknown",
    detail: contextReachability ? `Context method ${context?.method ?? "unknown"}` : "No reachability context recorded",
  });

  const envLabel = labelValue(labels, ["environment:", "env:"]);
  const contextEnv = context?.environment && context.environment !== "unknown" ? context.environment : null;
  const targetEnv = target.environment && target.environment !== "unknown" ? target.environment : null;
  const envBucket = contextEnv ?? targetEnv ?? envLabel?.value ?? "unknown";
  const environmentFact = fact(envBucket, {
    value: envBucket,
    known: envBucket !== "unknown",
    source: contextEnv
      ? "context.environment"
      : targetEnv
        ? "target.environment"
        : envLabel
          ? `label:${envLabel.label}`
          : "target.environment",
    as_of: contextEnv ? isoDate(context?.updatedAt) : undefined,
    confidence: contextEnv ? ((context?.confidence as ContextConfidence) ?? "unknown") : targetEnv ? "high" : "unknown",
    detail: envBucket !== "unknown" ? `Environment ${envBucket}` : "No environment recorded",
  });

  const critLabel = labelValue(labels, ["criticality:", "tier:"]);
  const targetCrit =
    target.criticality && target.criticality !== "unknown" ? (target.criticality as TargetCriticality) : null;
  const critBucket = targetCrit ?? (critLabel?.value as TargetCriticality | undefined) ?? "unknown";
  const criticalityFact = fact(critBucket, {
    value: critBucket,
    known: critBucket !== "unknown",
    source: targetCrit ? "target.criticality" : critLabel ? `label:${critLabel.label}` : "target.criticality",
    confidence: targetCrit ? "high" : critLabel ? "medium" : "unknown",
    detail: critBucket !== "unknown" ? `Criticality ${critBucket}` : "No criticality recorded",
  });

  const ownerLabel = labelValue(labels, ["owner:"]);
  const owner = target.owner?.trim() || ownerLabel?.value || null;

  const fixState: FixState = deriveFixState(members);
  const fixMeta = deriveFixMetadata(members);
  const fixFact = fact(fixState, {
    value: fixMeta.versions.length ? fixMeta.versions : fixState,
    known: fixState !== "unknown",
    source: fixMeta.source,
    confidence: fixMeta.versions.length ? "high" : fixState === "unknown" ? "unknown" : "medium",
    detail: fixMeta.package
      ? `${fixMeta.package}${fixMeta.installedVersions.length ? `@${fixMeta.installedVersions[0]}` : ""}${
          fixMeta.versions.length ? ` -> ${fixMeta.versions.join(", ")}` : ""
        }`
      : undefined,
  });

  const lifecycle = aggregateLifecycle(members);
  const lifecycleFact = fact(lifecycle, {
    value: lifecycle,
    known: true,
    source: "findings.lifecycle",
    confidence: "high",
  });

  const timeSensitivity = aggregateTimeSensitivity(members);
  const timeSensitivityFact = fact(timeSensitivity, {
    value: timeSensitivity,
    known: true,
    source: "finding.secret_classification",
    confidence: timeSensitivity === "secret" ? "medium" : "high",
    detail: timeSensitivity === "secret" ? "Secret/credential exposure" : undefined,
  });

  const factors: DecisionFactors = {
    severity,
    confidence: fact(sourceConfidence, {
      value: sourceConfidence,
      known: sourceConfidence !== "unknown",
      source: "finding.confidence_max",
      confidence: sourceConfidence,
      detail: sourceConfidence === "unknown" ? "No member confidence value" : undefined,
    }),
    "exploitability.kev": kevFact,
    "exploitability.epss": epssFact,
    exposure: exposureFact,
    reachability: reachabilityFact,
    environment: environmentFact,
    criticality: criticalityFact,
    fix: fixFact,
    lifecycle: lifecycleFact,
    time_sensitivity: timeSensitivityFact,
    detector_trust: detectorTrust,
  };

  return { factors, owner, trustBucket };
}

export function factorBuckets(factors: DecisionFactors): Partial<Record<FactorKey, string>> {
  const out: Partial<Record<FactorKey, string>> = {};
  for (const [key, value] of Object.entries(factors)) {
    out[key as FactorKey] = value.bucket;
  }
  return out;
}

export function computePacketConfidence(input: {
  members: FactorMember[];
  factors: DecisionFactors;
}): ContextConfidence {
  const severityUnscored = input.factors.severity.bucket === "unscored";
  const sourceConfidence = aggregateConfidence(input.members);
  return packetConfidence({
    sourceConfidence,
    severityUnscored,
    trust: input.factors.detector_trust.bucket,
    exposure: input.factors.exposure.bucket,
    reachability: input.factors.reachability.bucket,
    criticality: input.factors.criticality.bucket,
  });
}

export function memberAdvisoryIds(member: FactorMember): string[] {
  return extractAdvisoryIds({
    advisory_ids: member.advisory_ids ?? member.advisoryIds ?? [],
    evidence: member.evidence ?? undefined,
    sourceMetadata: member.sourceMetadata ?? undefined,
  });
}

export function memberIsSecret(member: FactorMember): boolean {
  return isSecretFinding({
    category: member.category,
    title: member.title,
    cwe: member.cwe,
    evidence: member.evidence,
    sourceMetadata: member.sourceMetadata,
  });
}

export function memberTrustKey(member: FactorMember): { tool: string; ruleKey: string } {
  return {
    tool: member.tool ?? "unknown",
    ruleKey: memberRuleKey(member),
  };
}
