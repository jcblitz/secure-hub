import { describe, expect, it } from "vitest";
import { parseSixPhase } from "../src/adapters/six-phase";
import { parseUnitReview } from "../src/adapters/unit-review";
import { parseSarif } from "../src/adapters/sarif";
import { parseArtex } from "../src/adapters/artex";
import { detectShape } from "../src/adapters/detect";

describe("security-audit six-phase adapter", () => {
  const data = [
    {
      verdict: "confirmed",
      fingerprint: "sqli-1",
      title: "SQL injection",
      description: "q is concatenated",
      root_cause: "raw string",
      intended_behavior: "parameterized",
      trace: [{ kind: "sink", file: "src/a.ts", line: 10, scope: "query", description: "sink" }],
      evidence: [{ file: "src/a.ts", line: 10, description: "evidence" }],
      conditions: [{ kind: "authentication_level", description: "anonymous" }],
      execution: {
        attacker_perspective: "anonymous",
        payloads: ["' OR 1=1--"],
        instructions: ["send it"],
        observed_result: "all rows",
      },
      remediation: { strategy: "parameterize" },
      severity: {
        likelihood: { score: "high", reason: "public" },
        impact: { score: "high", reason: "disclosure" },
        overall_severity: "high",
      },
      confidence: { score: "high", reason: "reproduced" },
    },
    {
      verdict: "needs_validation",
      fingerprint: "redirect-1",
      title: "Open redirect",
      description: "return parameter",
      claimed_root_cause: "no allowlist",
      trace: [{ kind: "sink", file: "src/b.ts", line: 4, scope: "redirect", description: "sink" }],
      evidence: [{ file: "src/b.ts", line: 4, description: "evidence" }],
      blockers: ["no staging access"],
      validation_plan: { local: "run it" },
    },
    {
      verdict: "rejected",
      fingerprint: "xss-1",
      title: "Reflected XSS",
      description: "escaped",
      claimed_root_cause: "none",
      trace: [{ kind: "sink", file: "src/c.ts", line: 1, scope: "render", description: "sink" }],
      evidence: [{ file: "src/c.ts", line: 1, description: "framework escapes" }],
      reason: "framework escaping",
    },
  ];

  it("maps verdicts to status and verification", () => {
    const result = parseSixPhase(data);
    expect(result.tool).toBe("security-audit-skill");
    expect(result.runStatus).toBe("complete");
    expect(result.findings).toHaveLength(3);
    expect(result.findings[0]).toMatchObject({
      source_fingerprint: "sqli-1",
      status_hint: "confirmed",
      verification_hint: "not_assessed",
      severity: "high",
    });
    expect(result.findings[1]).toMatchObject({ status_hint: "open", verification_hint: "blocked" });
    expect(result.findings[2]).toMatchObject({ status_hint: "false_positive" });
  });

  it("normalizes informational severity", () => {
    const result = parseSixPhase([
      {
        ...data[0],
        fingerprint: "info-1",
        severity: { overall_severity: "informational" },
      },
    ]);
    expect(result.findings[0]?.severity).toBe("info");
  });

  it("detects the shape", () => {
    expect(detectShape(data)).toBe("six-phase");
  });
});

describe("security-audit unit-review adapter", () => {
  const data = {
    commit: "abc1234",
    summary: { units: { total: 2, reviewed: 2, carried: 0, failed: 1 }, findings: 3 },
    findings: [
      {
        id: "f-1",
        file: "src/a.ts",
        line: 10,
        category: "auth",
        cwe: "CWE-287",
        title: "Auth bypass",
        severity: "high",
        confidence: "high",
        attacker: "anonymous",
        path: "route -> handler",
        missing_control: "authentication",
        impact: "admin access",
        fix: "require authentication",
        check: { verdict: "confirmed", reason: "verified" },
      },
      {
        id: "f-2",
        file: "src/b.ts",
        line: 20,
        title: "Primitive",
        severity: "low",
        confidence: "medium",
        category: "primitive",
        check: { verdict: "primitive", reason: "not directly exploitable" },
      },
      {
        id: "f-3",
        file: "src/c.ts",
        line: 30,
        title: "Refuted issue",
        severity: "medium",
        confidence: "low",
        check: { verdict: "refuted", reason: "guard exists" },
      },
    ],
    not_seen_again: [{ id: "f-2", file: "src/b.ts", line: 20, severity: "low", title: "Primitive" }],
  };

  it("maps check verdicts and not-seen-again ids", () => {
    const result = parseUnitReview(data);
    expect(result.sourceRef).toBe("abc1234");
    expect(result.runStatus).toBe("partial");
    expect(result.findings[0]).toMatchObject({ status_hint: "confirmed" });
    expect(result.findings[1]).toMatchObject({ status_hint: "open", verification_hint: "blocked" });
    expect(result.findings[2]).toMatchObject({ status_hint: "false_positive" });
    expect(result.notDetectedFingerprints).toEqual(["f-2"]);
    expect(detectShape(data)).toBe("unit-review");
  });
});

describe("SARIF adapter", () => {
  const data = {
    version: "2.1.0",
    runs: [
      {
        tool: { driver: { name: "Semgrep", version: "1.90.0", rules: [{ id: "rule-1" }] } },
        invocations: [{ executionSuccessful: false }],
        results: [
          {
            ruleId: "rule-1",
            level: "error",
            message: { text: "SQL injection" },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: "src/a.js" },
                  region: { startLine: 42, startColumn: 3 },
                },
              },
            ],
            partialFingerprints: { primaryLocationLineHash: "abc" },
            properties: { "security-severity": "9.8" },
          },
          {
            ruleId: "rule-1",
            level: "warning",
            message: { text: "Suppressed finding" },
            locations: [{ physicalLocation: { artifactLocation: { uri: "test/x.js" } } }],
            suppressions: [{ kind: "external" }],
          },
        ],
      },
    ],
  };

  it("maps severity, suppression and partial runs", () => {
    const result = parseSarif(data);
    expect(result.tool).toBe("sarif:semgrep");
    expect(result.runStatus).toBe("partial");
    expect(result.findings[0]).toMatchObject({ severity: "critical", location: { file: "src/a.js", line: 42 } });
    expect(result.findings[1]).toMatchObject({ status_hint: "risk_accepted" });
    expect(detectShape(data)).toBe("sarif");
  });
});

describe("ARTEX adapter", () => {
  const base = {
    finding_id: 10,
    id: 100,
    vulnclass: "SQL Injection",
    name: "SQL injection in search",
    severity: "high",
    status: "pending",
    verification_status: "unverified",
    summary: "injectable",
    task_id: 7,
    assets: [
      { id: 1, type: "url", label: "https://shop.example.com/search?q=" },
      { id: 2, type: "ip", label: "10.0.0.5" },
    ],
  };

  it("maps statuses and computes a stable fingerprint independent of asset order", () => {
    const one = parseArtex([base]);
    const reordered = parseArtex([{ ...base, assets: [...base.assets].reverse() }]);
    expect(one.findings[0]).toMatchObject({
      status_hint: "open",
      verification_hint: "unverified",
      category: "SQL Injection",
    });
    expect(one.findings[0]?.source_fingerprint).toBe(reordered.findings[0]?.source_fingerprint);
    expect(one.findings[0]?.source_id).toBe("10");
    expect(detectShape([base])).toBe("artex");
  });

  it("maps a verified fixed finding", () => {
    const result = parseArtex([{ ...base, status: "fixed", verification_status: "verified" }]);
    expect(result.findings[0]).toMatchObject({ status_hint: "fixed", verification_hint: "verified" });
  });

  it("maps the verification false_positive value onto the status", () => {
    const result = parseArtex([{ ...base, status: "pending", verification_status: "false_positive" }]);
    expect(result.findings[0]).toMatchObject({ status_hint: "false_positive", verification_hint: "not_assessed" });
  });
});
