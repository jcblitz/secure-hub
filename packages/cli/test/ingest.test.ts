import { describe, expect, it } from "vitest";
import { parseAuditFile } from "../src/ingest";

describe("security-audit input detection", () => {
  it("treats an empty findings array as a complete clean six-phase run", () => {
    const result = parseAuditFile([], undefined);
    expect(result.tool).toBe("security-audit-skill");
    expect(result.runStatus).toBe("complete");
    expect(result.findings).toEqual([]);
    expect(result.notDetectedFingerprints).toEqual([]);
  });

  it("detects a six-phase array", () => {
    const result = parseAuditFile(
      [
        {
          verdict: "confirmed",
          fingerprint: "cli-test-1",
          title: "Test finding",
          description: "A finding",
          severity: { overall_severity: "high" },
        },
      ],
      undefined,
    );
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]?.source_fingerprint).toBe("cli-test-1");
  });

  it("detects a unit-review object", () => {
    const result = parseAuditFile(
      {
        commit: "abc1234",
        summary: { units: { total: 1, reviewed: 1, carried: 0, failed: 0 } },
        findings: [],
        not_seen_again: [],
      },
      undefined,
    );
    expect(result.metadata?.workflow).toBe("unit-review");
    expect(result.sourceRef).toBe("abc1234");
  });

  it("rejects an unrecognized shape", () => {
    expect(() => parseAuditFile({ nope: true }, undefined)).toThrow(/Unrecognized/);
  });
});
