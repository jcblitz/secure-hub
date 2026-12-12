import { describe, expect, it } from "vitest";
import { computeIdentityHash, normalizeUrlKey } from "../src/identity";

describe("finding identity", () => {
  it("trusts a tool-supplied fingerprint and ignores line drift", () => {
    const a = computeIdentityHash({
      tool: "security-audit-skill",
      sourceFingerprint: "sqli-search",
      location: { kind: "source", file: "src/search.ts", line: 10 },
      category: "sql-injection",
      title: "SQL injection",
    });
    const b = computeIdentityHash({
      tool: "security-audit-skill",
      sourceFingerprint: "sqli-search",
      location: { kind: "source", file: "src/search.ts", line: 99 },
      category: "sql-injection",
      title: "SQL injection (renamed)",
    });
    expect(a).toBe(b);
  });

  it("falls back to location/category/title and still ignores line numbers", () => {
    const a = computeIdentityHash({
      tool: "generic",
      location: { kind: "source", file: "src/a.ts", line: 4 },
      category: "xss",
      title: "Reflected XSS",
    });
    const b = computeIdentityHash({
      tool: "generic",
      location: { kind: "source", file: "src/a.ts", line: 500 },
      category: "XSS",
      title: "reflected   xss",
    });
    expect(a).toBe(b);
  });

  it("separates tools and targets are separated by the unique constraint", () => {
    const left = computeIdentityHash({ tool: "tool-a", sourceFingerprint: "same", title: "x" });
    const right = computeIdentityHash({ tool: "tool-b", sourceFingerprint: "same", title: "x" });
    expect(left).not.toBe(right);
  });

  it("strips query strings and fragments from URL identity", () => {
    expect(normalizeUrlKey("https://Shop.Example.com/search?q=1#frag")).toBe(
      "https://shop.example.com/search",
    );
  });
});
