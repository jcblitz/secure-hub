import { describe, expect, it } from "vitest";
import { LINK_THRESHOLD, scoreLink } from "../src/linking";

const sourceFinding = {
  id: "a",
  tool: "security-audit-skill",
  title: "Error-based SQL injection in the site search API",
  category: "sql-injection",
  cwe: ["CWE-89"],
  location: { kind: "source", file: "web/src/pages/search.tsx", line: 88 },
  assets: [],
};

const infraFinding = {
  id: "b",
  tool: "artex",
  title: "Error-based SQL injection in the site search API",
  category: "SQL Injection",
  cwe: [],
  location: { kind: "url", url: "https://shop.acme.com/search?q=" },
  assets: [{ kind: "url", value: "https://shop.acme.com/search?q=" }],
};

describe("probable duplicate scoring", () => {
  it("suggests a cross-tool SQL injection match", () => {
    const result = scoreLink(sourceFinding, infraFinding);
    expect(result.score).toBeGreaterThanOrEqual(LINK_THRESHOLD);
    expect(result.reasons.length).toBeGreaterThan(0);
  });

  it("never links the same tool", () => {
    expect(scoreLink(sourceFinding, { ...sourceFinding, id: "c" }).score).toBe(0);
  });

  it("returns zero for different defect families", () => {
    const xss = {
      ...infraFinding,
      category: "Cross-site scripting",
      title: "Reflected XSS in the search page",
    };
    expect(scoreLink(sourceFinding, xss).score).toBe(0);
  });

  it("returns zero for unrelated titles in the same family", () => {
    const unrelated = {
      ...infraFinding,
      title: "Unrelated thing",
      category: "SQL Injection",
      location: { kind: "url", url: "https://shop.acme.com/other" },
    };
    expect(scoreLink(sourceFinding, unrelated).score).toBeLessThan(LINK_THRESHOLD);
  });
});
