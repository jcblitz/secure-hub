import { normalizeText } from "./identity";

export interface LinkableLocation {
  kind?: string | null;
  file?: string | null;
  line?: number | null;
  url?: string | null;
  asset?: string | null;
}

export interface LinkableAsset {
  kind?: string | null;
  value?: string | null;
  label?: string | null;
}

export interface LinkableFinding {
  id: string;
  tool: string;
  title: string;
  category?: string | null;
  cwe?: string[] | null;
  description?: string | null;
  location?: LinkableLocation | null;
  assets?: LinkableAsset[] | null;
}

export interface LinkScore {
  score: number;
  reasons: string[];
}

const STOP_WORDS = new Set(
  "a an and are as at be by can for from in into is it its no not of on or that the this to via when with without".split(" "),
);

const FAMILIES: Array<{ id: string; label: string; patterns: RegExp[] }> = [
  {
    id: "sql-injection",
    label: "SQL injection",
    patterns: [/sql\s*inject/i, /\bsqli\b/i, /cwe-?89\b/i, /sql injection/i],
  },
  {
    id: "xss",
    label: "cross-site scripting",
    patterns: [/cross[-\s]?site scripting/i, /\bxss\b/i, /cwe-?79\b/i],
  },
  {
    id: "ssrf",
    label: "server-side request forgery",
    patterns: [/server[-\s]?side request forgery/i, /\bssrf\b/i, /cwe-?918\b/i],
  },
  {
    id: "access-control",
    label: "broken access control",
    patterns: [/\bidor\b/i, /\bbola\b/i, /broken object level/i, /access[-\s]?control/i, /authoriz/i, /privilege escalation/i, /cwe-?639\b/i, /cwe-?285\b/i, /cwe-?862\b/i, /cwe-?863\b/i],
  },
  {
    id: "authentication",
    label: "authentication weakness",
    patterns: [/authentication/i, /default credential/i, /weak jwt/i, /\bjwt\b/i, /session fixation/i, /auth(?:entication)? bypass/i, /cwe-?287\b/i, /cwe-?306\b/i, /cwe-?347\b/i, /cwe-?798\b/i],
  },
  {
    id: "code-execution",
    label: "code execution / deserialization",
    patterns: [/command injection/i, /remote code execution/i, /\brce\b/i, /deserializ/i, /code execution/i, /cwe-?78\b/i, /cwe-?502\b/i],
  },
  {
    id: "path-traversal",
    label: "path traversal",
    patterns: [/path traversal/i, /directory traversal/i, /\blfi\b/i, /cwe-?22\b/i, /cwe-?98\b/i],
  },
  {
    id: "secrets",
    label: "exposed secret",
    patterns: [/hard[-\s]?coded/i, /exposed secret/i, /api key/i, /credential/i, /cwe-?798\b/i],
  },
  {
    id: "cryptography",
    label: "weak cryptography",
    patterns: [/weak (?:crypto|hash|cipher|key)/i, /\btls\b/i, /cwe-?326\b/i, /cwe-?327\b/i, /cwe-?330\b/i],
  },
  {
    id: "xxe",
    label: "XML external entity",
    patterns: [/\bxxe\b/i, /xml external entit/i, /cwe-?611\b/i],
  },
  {
    id: "csrf",
    label: "cross-site request forgery",
    patterns: [/\bcsrf\b/i, /cross[-\s]?site request forgery/i, /cwe-?352\b/i],
  },
  {
    id: "misconfiguration",
    label: "security misconfiguration",
    patterns: [/misconfig/i, /debug mode/i, /\bcors\b/i, /security header/i, /cwe-?16\b/i, /cwe-?1004\b/i],
  },
];

export function categoryFamily(finding: LinkableFinding): { id: string; label: string } | null {
  const haystack = [finding.category, finding.title, ...(finding.cwe ?? [])].filter(Boolean).join(" ");
  if (!haystack) return null;
  for (const family of FAMILIES) {
    if (family.patterns.some((pattern) => pattern.test(haystack))) {
      return { id: family.id, label: family.label };
    }
  }
  return null;
}

export function titleTokens(title: string): Set<string> {
  return new Set(
    normalizeText(title)
      .split(/[^a-z0-9]+/)
      .filter((word) => word.length > 1 && !STOP_WORDS.has(word)),
  );
}

function overlapCoefficient(a: Set<string>, b: Set<string>): number {
  if (!a.size || !b.size) return 0;
  let shared = 0;
  for (const word of a) if (b.has(word)) shared += 1;
  return shared / Math.min(a.size, b.size);
}

function pathTokens(value: string): Set<string> {
  return new Set(
    normalizeText(value)
      .split(/[^a-z0-9]+/)
      .filter((word) => word.length > 1),
  );
}

function locationSimilarity(a: LinkableFinding, b: LinkableFinding): { score: number; reason?: string } {
  const fileA = a.location?.file;
  const fileB = b.location?.file;
  if (fileA && fileB) {
    if (normalizeText(fileA) === normalizeText(fileB)) {
      return { score: 1, reason: `same source file ${fileA}` };
    }
    const baseA = fileA.split("/").pop();
    const baseB = fileB.split("/").pop();
    if (baseA && baseA === baseB) return { score: 0.6, reason: `same source file name ${baseA}` };
  }

  const urlA = a.location?.url ?? a.assets?.find((asset) => asset.kind === "url")?.value ?? undefined;
  const urlB = b.location?.url ?? b.assets?.find((asset) => asset.kind === "url")?.value ?? undefined;
  const sourcePath = fileA ?? fileB;
  const url = urlA ?? urlB;

  if (url && sourcePath) {
    const urlPath = (() => {
      try {
        return new URL(url).pathname;
      } catch {
        return url;
      }
    })();
    const shared = overlapCoefficient(pathTokens(sourcePath), pathTokens(urlPath));
    if (shared >= 0.5) return { score: 0.6, reason: "source path resembles the affected URL path" };
  }

  if (urlA && urlB) {
    try {
      const pathA = new URL(urlA).pathname.replace(/\/+$/, "").toLowerCase();
      const pathB = new URL(urlB).pathname.replace(/\/+$/, "").toLowerCase();
      if (pathA && pathA === pathB) return { score: 0.8, reason: "same URL path" };
    } catch {
      if (normalizeText(urlA) === normalizeText(urlB)) return { score: 0.8, reason: "same URL" };
    }
  }

  const assetsA = new Set((a.assets ?? []).map((asset) => normalizeText(asset.value ?? asset.label ?? "")).filter(Boolean));
  const assetsB = new Set((b.assets ?? []).map((asset) => normalizeText(asset.value ?? asset.label ?? "")).filter(Boolean));
  for (const asset of assetsA) {
    if (assetsB.has(asset)) return { score: 0.5, reason: `shared asset ${asset}` };
  }

  return { score: 0 };
}

/**
 * Conservative cross-tool duplicate suggestion. Different tools only; a family
 * mismatch (SQL injection vs XSS) returns 0 rather than relying on fuzzy titles.
 */
export function scoreLink(a: LinkableFinding, b: LinkableFinding): LinkScore {
  if (normalizeText(a.tool) === normalizeText(b.tool)) return { score: 0, reasons: [] };
  if (a.id === b.id) return { score: 0, reasons: [] };

  const familyA = categoryFamily(a);
  const familyB = categoryFamily(b);
  const reasons: string[] = [];
  let score = 0;

  if (familyA && familyB) {
    if (familyA.id !== familyB.id) return { score: 0, reasons: [] };
    score += 0.45;
    reasons.push(`same defect family: ${familyA.label}`);
  }

  const titleScore = overlapCoefficient(titleTokens(a.title), titleTokens(b.title));
  if (titleScore > 0) {
    score += titleScore * 0.35;
    reasons.push(`title similarity ${(titleScore * 100).toFixed(0)}%`);
  }

  const cweA = new Set((a.cwe ?? []).map(normalizeText).filter(Boolean));
  const cweB = new Set((b.cwe ?? []).map(normalizeText).filter(Boolean));
  if (cweA.size && cweB.size) {
    for (const cwe of cweA) {
      if (cweB.has(cwe)) {
        score += 0.15;
        reasons.push(`shared ${cwe.toUpperCase()}`);
        break;
      }
    }
  }

  const location = locationSimilarity(a, b);
  if (location.score > 0) {
    score += location.score * 0.2;
    if (location.reason) reasons.push(location.reason);
  }

  return { score: Math.min(1, score), reasons };
}

export const LINK_THRESHOLD = 0.55;
