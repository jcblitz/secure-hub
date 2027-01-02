import { describe, expect, it } from "vitest";
import {
  DEFAULT_DECISION_POLICY,
  DecisionPolicySchema,
  evaluatePolicy,
  inferCoverageFromRun,
  normalizeSeverity,
} from "../src/index";
import { normalizeCweIds, extractAdvisoryIds, isSecretFinding } from "../src/weakness";
import { coversSubject, findingSubjectRefs, runCoversRefs, normalizeCoverageSubject } from "../src/coverage";
import {
  aggregateAdvisoryIds,
  aggregateConfidence,
  aggregateLifecycle,
  aggregateSeverity,
  aggregateTimeSensitivity,
  deriveFixMetadata,
  deriveFixState,
} from "../src/vulnerabilities";

describe("unscored severity", () => {
  it("maps missing and unknown to unscored while explicit informational stays info", () => {
    expect(normalizeSeverity(undefined)).toBe("unscored");
    expect(normalizeSeverity("")).toBe("unscored");
    expect(normalizeSeverity("UNKNOWN")).toBe("unscored");
    expect(normalizeSeverity("informational")).toBe("info");
    expect(normalizeSeverity("HIGH")).toBe("high");
  });
});

describe("default policy evaluation", () => {
  const buckets = {
    severity: "high",
    confidence: "high",
    "exploitability.kev": "no",
    "exploitability.epss": "low",
    exposure: "internal",
    reachability: "unknown",
    environment: "prod",
    criticality: "medium",
    fix: "fixed_available",
    lifecycle: "active",
    time_sensitivity: "none",
    detector_trust: "unknown",
  } as const;

  it("validates the default policy schema", () => {
    expect(() => DecisionPolicySchema.parse(DEFAULT_DECISION_POLICY)).not.toThrow();
  });

  it("puts KEV + exposed critical/high work into act_now", () => {
    const result = evaluatePolicy(
      { ...buckets, "exploitability.kev": "yes", exposure: "internet", severity: "medium" },
      DEFAULT_DECISION_POLICY,
    );
    expect(result.lane).toBe("act_now");
    expect(result.matched_rule).toBe("act-kev-exposed");
    expect(result.explanation.join(" ")).toContain("exploitability.kev = yes");
  });

  it("puts secrets in prod into act_now", () => {
    const result = evaluatePolicy(
      { ...buckets, time_sensitivity: "secret", confidence: "high", environment: "prod" },
      DEFAULT_DECISION_POLICY,
    );
    expect(result.lane).toBe("act_now");
    expect(result.matched_rule).toBe("act-secret-prod");
  });

  it("routes unknown confidence or unscored severity to validate", () => {
    expect(evaluatePolicy({ ...buckets, confidence: "unknown" }, DEFAULT_DECISION_POLICY).lane).toBe("validate");
    expect(evaluatePolicy({ ...buckets, severity: "unscored", confidence: "high" }, DEFAULT_DECISION_POLICY).lane).toBe(
      "validate",
    );
  });

  it("routes fixed-unverified to verify and closed to accept", () => {
    expect(evaluatePolicy({ ...buckets, lifecycle: "verify" }, DEFAULT_DECISION_POLICY).lane).toBe("verify");
    expect(evaluatePolicy({ ...buckets, lifecycle: "done" }, DEFAULT_DECISION_POLICY).lane).toBe("accept");
    expect(evaluatePolicy({ ...buckets, lifecycle: "accepted" }, DEFAULT_DECISION_POLICY).lane).toBe("accept");
  });

  it("routes exposed high to fix_now, unexposed high to plan, low to monitor", () => {
    expect(
      evaluatePolicy({ ...buckets, severity: "high", exposure: "internet", environment: "dev" }, DEFAULT_DECISION_POLICY)
        .lane,
    ).toBe("fix_now");
    expect(
      evaluatePolicy(
        { ...buckets, severity: "high", exposure: "internal", environment: "dev", criticality: "low" },
        DEFAULT_DECISION_POLICY,
      ).lane,
    ).toBe("plan");
    expect(
      evaluatePolicy(
        { ...buckets, severity: "low", exposure: "internal", environment: "dev", criticality: "low" },
        DEFAULT_DECISION_POLICY,
      ).lane,
    ).toBe("monitor");
  });

  it("sums points deterministically and reports unknown factors", () => {
    const result = evaluatePolicy({ ...buckets, reachability: "unknown" }, DEFAULT_DECISION_POLICY);
    expect(result.rank_score).toBeGreaterThan(0);
    expect(result.explanation.join(" ")).toContain("Unknown factors: reachability");
    expect(evaluatePolicy({ ...buckets }, DEFAULT_DECISION_POLICY).rank_score).toBe(result.rank_score);
  });
});

describe("coverage helpers", () => {
  it("normalizes and matches exact and prefix subjects with boundaries", () => {
    expect(normalizeCoverageSubject("file", "./src/api/")).toBe("src/api");
    expect(normalizeCoverageSubject("url", "https://API.example.com/path/?q=1")).toBe("https://api.example.com/path");
    const subject = { kind: "file" as const, key: "src/api", match: "prefix" as const };
    expect(coversSubject([subject], { kind: "file", key: "src/api/search.ts" })).toBe(true);
    expect(coversSubject([subject], { kind: "file", key: "src/apix/search.ts" })).toBe(false);
  });

  it("requires all finding subject refs to be covered", () => {
    const refs = findingSubjectRefs({
      location: { kind: "source", file: "src/api/search.ts" },
      evidence: { pkg_name: "lodash", purl: "pkg:npm/lodash@4.17.20" },
    });
    expect(refs.some((ref) => ref.kind === "file")).toBe(true);
    expect(refs.some((ref) => ref.kind === "package")).toBe(true);
    const partial = runCoversRefs([{ kind: "file", key: "src", match: "prefix" }], refs);
    expect(partial.covered).toBe(false);
    expect(partial.reason).toBe("coverage_incomplete");
    const full = runCoversRefs(
      [
        { kind: "file", key: "src", match: "prefix" },
        { kind: "package", key: "pkg:npm/lodash@4.17.20", match: "exact" },
      ],
      refs,
    );
    expect(full.covered).toBe(true);
  });

  it("infers coverage from scope only for source-based complete formats", () => {
    const inferred = inferCoverageFromRun({ tool: "security-audit-skill", scope: ["src/"] });
    expect(inferred.source).toBe("inferred");
    expect(inferred.subjects[0]).toMatchObject({ kind: "file", key: "src", match: "prefix" });
    expect(inferCoverageFromRun({ tool: "trivy", scope: ["src/"] }).source).toBe("unknown");
    const declared = inferCoverageFromRun({
      tool: "trivy",
      coverage: { subjects: [{ kind: "package", key: "pkg:npm/lodash" }] },
    });
    expect(declared.source).toBe("declared");
  });
});

describe("weakness and aggregation helpers", () => {
  it("normalizes CWE and extracts advisory ids", () => {
    expect(normalizeCweIds(["cwe-89", "CWE-79", "not-a-cwe"])).toEqual(["CWE-89", "CWE-79"]);
    expect(
      extractAdvisoryIds({
        evidence: { vulnerability_id: "CVE-2024-9143", references: ["https://example.test/GHSA-aaaa-bbbb-cccc"] },
      }),
    ).toEqual(["CVE-2024-9143", "GHSA-AAAA-BBBB-CCCC"]);
  });

  it("detects secret findings", () => {
    expect(isSecretFinding({ category: "API", title: "API token", evidence: { class: "secret" } })).toBe(true);
    expect(isSecretFinding({ category: "vulnerability", title: "SQL injection", cwe: ["CWE-89"] })).toBe(false);
  });

  it("aggregates severity, confidence, advisory ids and lifecycle across members", () => {
    const members = [
      {
        severity: "medium",
        status: "fixed",
        verificationStatus: "unverified",
        detectionState: "detected",
        confidence: "medium",
        advisory_ids: ["CVE-2024-0002"],
      },
      {
        severity: "high",
        status: "open",
        verificationStatus: "not_assessed",
        detectionState: "detected",
        confidence: "high",
        evidence: { vulnerability_id: "CVE-2024-0001" },
      },
    ];
    expect(aggregateSeverity(members).severity).toBe("high");
    expect(aggregateConfidence(members)).toBe("high");
    expect(aggregateAdvisoryIds(members)).toEqual(["CVE-2024-0001", "CVE-2024-0002"]);
    expect(aggregateLifecycle(members)).toBe("active");
    expect(aggregateLifecycle([{ ...members[0]!, status: "fixed", verificationStatus: "unverified" }])).toBe("verify");
    expect(aggregateLifecycle([{ ...members[0]!, status: "fixed", verificationStatus: "verified" }])).toBe("done");
    expect(aggregateLifecycle([{ ...members[0]!, status: "risk_accepted", riskAcceptedUntil: "2000-01-01" }])).toBe(
      "active",
    );
    expect(aggregateLifecycle([{ ...members[0]!, status: "risk_accepted", riskAcceptedUntil: "2999-01-01" }])).toBe(
      "accepted",
    );
  });

  it("derives fix metadata and state from canonical and evidence fields", () => {
    const members = [
      {
        severity: "high",
        evidence: { pkg_name: "path-to-regexp", installed_version: "0.1.10", fixed_version: "0.1.12" },
        remediation: { strategy: "Upgrade" },
      },
    ];
    expect(deriveFixState(members)).toBe("fixed_available");
    const fix = deriveFixMetadata(members);
    expect(fix.package).toBe("path-to-regexp");
    expect(fix.versions).toEqual(["0.1.12"]);
    expect(fix.installedVersions).toEqual(["0.1.10"]);
    expect(aggregateTimeSensitivity([{ severity: "high", category: "secret" }])).toBe("secret");
  });
});
