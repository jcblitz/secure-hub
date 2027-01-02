import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import { config as loadEnv } from "dotenv";
import { eq } from "drizzle-orm";
import {
  IngestEnvelopeSchema,
  type ApiScope,
  type CanonicalFindingInput,
  type IngestEnvelopeInput,
  type TargetKind,
} from "@secure-hub/contracts";
import { parseArtex, parseSixPhase } from "@secure-hub/contracts";
import { getDb, getPool } from "@/db/client";
import { campaigns, labels, targetLabels, targets } from "@/db/schema";
import { ingestEnvelope } from "@/lib/ingest/service";
import { seedBase } from "./seed";

loadEnv({ path: ".env.local" });
loadEnv();

const actor = {
  type: "system" as const,
  label: "seed-demo",
  scopes: ["read", "ingest", "write"] as ApiScope[],
};

async function ensureTarget(input: {
  slug: string;
  name: string;
  kind: TargetKind;
  externalRef?: string;
  labels: string[];
  criticality?: "critical" | "high" | "medium" | "low" | "unknown";
  environment?: "prod" | "staging" | "dev" | "test" | "unknown";
  owner?: string;
}) {
  const db = getDb();
  let row = (await db.select().from(targets).where(eq(targets.slug, input.slug)).limit(1))[0];
  if (!row) {
    row = (
      await db
        .insert(targets)
        .values({
          id: randomUUID(),
          slug: input.slug,
          name: input.name,
          kind: input.kind,
          externalRef: input.externalRef,
          description: `Demo target ${input.name}`,
          criticality: input.criticality ?? "unknown",
          environment: input.environment ?? "unknown",
          owner: input.owner ?? null,
        })
        .returning()
    )[0]!;
  }
  for (const name of input.labels) {
    const inserted = await db
      .insert(labels)
      .values({ id: randomUUID(), name })
      .onConflictDoNothing({ target: labels.name })
      .returning({ id: labels.id });
    const labelId =
      inserted[0]?.id ??
      (await db.select({ id: labels.id }).from(labels).where(eq(labels.name, name)).limit(1))[0]?.id;
    if (labelId) {
      await db.insert(targetLabels).values({ targetId: row.id, labelId }).onConflictDoNothing();
    }
  }
  return row;
}

async function ensureCampaign(slug: string, name: string) {
  const db = getDb();
  const existing = await db.select().from(campaigns).where(eq(campaigns.slug, slug)).limit(1);
  if (existing[0]) return existing[0];
  return (
    await db
      .insert(campaigns)
      .values({ id: randomUUID(), slug, name, description: `Demo campaign ${name}` })
      .returning()
  )[0]!;
}

function envelope(
  tool: string,
  targetSlug: string,
  campaign: string,
  externalId: string,
  findings: CanonicalFindingInput[],
  sourceRef: string,
  status: "complete" | "partial" = "complete",
): IngestEnvelopeInput {
  return {
    tool,
    target: { slug: targetSlug, create: true, name: targetSlug },
    campaign,
    campaign_create: true,
    run: {
      external_id: externalId,
      status,
      source_ref: sourceRef,
      completed_at: new Date().toISOString(),
    },
    findings,
    metadata: { demo: true },
  };
}

const billingAudit = [
  {
    verdict: "confirmed",
    fingerprint: "billing-sqli-search",
    title: "Error-based SQL injection in the invoice search API",
    description: "The q parameter is concatenated into a SQL query without parameterization.",
    root_cause: "Raw string concatenation in src/api/invoices/search.ts.",
    intended_behavior: "The q parameter is bound as a query parameter.",
    trace: [
      {
        kind: "entrypoint",
        file: "src/api/invoices/search.ts",
        line: 18,
        scope: "GET /v1/invoices/search",
        description: "q enters the handler from the query string",
      },
      {
        kind: "sink",
        file: "src/api/invoices/search.ts",
        line: 42,
        scope: "db.query",
        description: "q is interpolated into the SQL string",
      },
    ],
    evidence: [
      {
        file: "src/api/invoices/search.ts",
        line: 42,
        description: "await db.query(`SELECT ... WHERE vendor LIKE '%${q}%'`)",
      },
    ],
    conditions: [{ kind: "authentication_level", description: "Any authenticated tenant user" }],
    execution: {
      attacker_perspective: "Authenticated tenant user",
      payloads: ["' OR 1=1--"],
      instructions: ["GET /v1/invoices/search?q=%27%20OR%201%3D1--", "Observe invoices from every tenant"],
      observed_result: "All invoices returned regardless of tenant",
    },
    remediation: {
      strategy: "Use a parameterized query.",
      code_changes: [
        {
          file_name: "src/api/invoices/search.ts",
          fixed_code: "await db.query('... WHERE vendor LIKE $1', [`%${q}%`])",
        },
      ],
    },
    severity: {
      likelihood: { score: "high", reason: "The endpoint is reachable by any tenant user." },
      impact: { score: "high", reason: "Cross-tenant invoice data disclosure." },
      overall_severity: "high",
    },
    confidence: { score: "high", reason: "Reproduced against a seeded database." },
  },
  {
    verdict: "confirmed",
    fingerprint: "billing-idor-invoices",
    title: "IDOR in invoice download",
    description: "The invoice id is used without checking tenant ownership.",
    root_cause: "downloadInvoice() loads by primary key and never compares invoice.tenant_id with the caller.",
    intended_behavior: "The caller's tenant must own the invoice.",
    trace: [
      {
        kind: "entrypoint",
        file: "src/api/invoices/download.ts",
        line: 22,
        scope: "GET /v1/invoices/:id/download",
        description: "id comes from the path",
      },
      {
        kind: "sink",
        file: "src/api/invoices/download.ts",
        line: 37,
        scope: "db.invoices.findUnique",
        description: "findUnique({ where: { id } })",
      },
    ],
    evidence: [
      {
        file: "src/api/invoices/download.ts",
        line: 37,
        description: "No tenant_id predicate in the lookup",
      },
    ],
    conditions: [{ kind: "authentication_level", description: "Any authenticated tenant user" }],
    execution: {
      attacker_perspective: "Authenticated tenant user",
      payloads: ["/v1/invoices/1042/download"],
      instructions: ["Replace the id with another tenant's invoice id", "Receive the PDF"],
      observed_result: "Another tenant's invoice PDF is returned",
    },
    remediation: {
      strategy: "Scope the lookup by the caller's tenant.",
      code_changes: [
        {
          file_name: "src/api/invoices/download.ts",
          fixed_code: "findFirst({ where: { id, tenantId: caller.tenantId } })",
        },
      ],
    },
    severity: {
      likelihood: { score: "high", reason: "Sequential ids make enumeration trivial." },
      impact: { score: "high", reason: "Cross-tenant document disclosure." },
      overall_severity: "high",
    },
    confidence: { score: "high", reason: "Reproduced with two tenants." },
  },
  {
    verdict: "confirmed",
    fingerprint: "billing-weak-jwt",
    title: "Weak JWT signing key can be brute-forced offline",
    description: "Session tokens are signed with a short, low-entropy secret from configuration.",
    root_cause: "JWT_SECRET defaults to 'dev-secret' and production does not reject the default.",
    intended_behavior: "A long random secret is required at boot.",
    trace: [
      {
        kind: "sink",
        file: "src/auth/session.ts",
        line: 12,
        scope: "SignJWT",
        description: "new SignJWT(...).sign(secret)",
      },
    ],
    evidence: [
      { file: "src/auth/session.ts", line: 12, description: "secret = process.env.JWT_SECRET ?? 'dev-secret'" },
    ],
    conditions: [{ kind: "system_configuration", description: "Production is started without overriding the default" }],
    execution: {
      attacker_perspective: "Unauthenticated attacker with a captured token",
      payloads: ["hashcat -m 16500 token.txt wordlist.txt"],
      instructions: ["Capture any session token", "Run an offline dictionary attack"],
      observed_result: "The signing key is recovered and forged admin tokens are accepted",
    },
    remediation: {
      strategy: "Generate a 256-bit secret per deployment and fail closed when it is missing.",
    },
    severity: {
      likelihood: { score: "medium", reason: "Requires a captured token." },
      impact: { score: "critical", reason: "Forged admin sessions." },
      overall_severity: "high",
    },
    confidence: { score: "high", reason: "Key recovered from the demo wordlist." },
  },
  {
    verdict: "confirmed",
    fingerprint: "billing-path-traversal",
    title: "Path traversal in report download",
    description: "The report name from the query string is joined to the export directory without normalization.",
    root_cause: "path.join(exportDir, req.query.name) without a containment check.",
    intended_behavior: "Only files below exportDir are served.",
    trace: [
      {
        kind: "entrypoint",
        file: "src/api/reports/download.ts",
        line: 15,
        scope: "GET /v1/reports/download?name=",
        description: "name is user-controlled",
      },
      {
        kind: "sink",
        file: "src/api/reports/download.ts",
        line: 28,
        scope: "fs.createReadStream",
        description: "The joined path is streamed",
      },
    ],
    evidence: [{ file: "src/api/reports/download.ts", line: 28, description: "createReadStream(filePath)" }],
    conditions: [{ kind: "authentication_level", description: "Authenticated user" }],
    execution: {
      attacker_perspective: "Authenticated user",
      payloads: ["../../etc/passwd"],
      instructions: ["GET /v1/reports/download?name=../../etc/passwd"],
      observed_result: "The /etc/passwd file is returned",
    },
    remediation: { strategy: "Resolve the path and verify it stays inside exportDir." },
    severity: {
      likelihood: { score: "medium", reason: "Requires authentication." },
      impact: { score: "medium", reason: "Read access to server files." },
      overall_severity: "low",
    },
    confidence: { score: "medium", reason: "Confirmed in a local sandbox." },
  },
  {
    verdict: "confirmed",
    fingerprint: "billing-hardcoded-stripe",
    title: "Hardcoded Stripe secret key in worker config",
    description: "A live-looking Stripe secret key is committed in the worker configuration.",
    root_cause: "src/workers/stripe.config.ts embeds sk_live_...",
    intended_behavior: "Secrets come from the secret manager at runtime.",
    trace: [
      {
        kind: "sink",
        file: "src/workers/stripe.config.ts",
        line: 9,
        scope: "module constant",
        description: "const STRIPE_KEY = 'sk_live_...'",
      },
    ],
    evidence: [{ file: "src/workers/stripe.config.ts", line: 9, description: "Committed secret literal" }],
    conditions: [],
    execution: {
      attacker_perspective: "Anyone with repository read access",
      payloads: ["stripe keys list --api-key sk_live_..."],
      instructions: ["Read the committed key", "Call the Stripe API"],
      observed_result: "The key is active",
    },
    remediation: { strategy: "Rotate the key immediately and load it from the secret manager." },
    severity: {
      likelihood: { score: "high", reason: "The repository is shared with contractors." },
      impact: { score: "high", reason: "Payment API access." },
      overall_severity: "medium",
    },
    confidence: { score: "high", reason: "The literal is committed." },
  },
];

const shopAudit = [
  {
    verdict: "confirmed",
    fingerprint: "shop-sqli-search",
    title: "Error-based SQL injection in the site search API",
    description: "The search endpoint builds SQL by concatenating the q parameter.",
    root_cause: "web/src/pages/search.tsx passes q into a raw query.",
    intended_behavior: "q is bound as a parameter.",
    trace: [
      {
        kind: "sink",
        file: "web/src/pages/search.tsx",
        line: 88,
        scope: "searchProducts",
        description: "Raw query interpolation",
      },
    ],
    evidence: [{ file: "web/src/pages/search.tsx", line: 88, description: "SELECT ... LIKE '%${q}%'" }],
    conditions: [{ kind: "authentication_level", description: "Anonymous" }],
    execution: {
      attacker_perspective: "Unauthenticated visitor",
      payloads: ["' OR 1=1--"],
      instructions: ["GET /search?q=%27%20OR%201%3D1--"],
      observed_result: "All products returned",
    },
    remediation: { strategy: "Parameterize the search query." },
    severity: {
      likelihood: { score: "high", reason: "Public endpoint." },
      impact: { score: "high", reason: "Database disclosure." },
      overall_severity: "high",
    },
    confidence: { score: "high", reason: "Reproduced against the demo deployment." },
  },
];

const artexFindings = [
  {
    finding_id: 101,
    id: 1001,
    vulnclass: "Remote Code Execution",
    name: "Fastjson deserialization remote command execution",
    severity: "critical",
    status: "confirmed",
    verification_status: "unverified",
    summary: "Fastjson 1.2.24 deserialization on /api/order allows unauthenticated command execution.",
    report: "# Fastjson deserialization\n\nA DNS callback proved execution.\n\n## Remediation\n\nUpgrade Fastjson to 1.2.83 or later.",
    task_id: 7,
    assets: [{ id: 1, type: "url", label: "https://shop.acme.com/api/order" }],
    traffic_count: 2,
    poe_level: 4,
    confidence_rationale: "Confirmed with a DNS callback and a second request.",
  },
  {
    finding_id: 102,
    id: 1002,
    vulnclass: "Default Credentials",
    name: "Default credentials on the admin console",
    severity: "high",
    status: "fixed",
    verification_status: "verified",
    summary: "The admin console accepted admin/admin.",
    report: "Credentials were rotated and the retest now returns 401.",
    task_id: 7,
    assets: [{ id: 2, type: "url", label: "https://admin.acme.com/" }],
    verification_note: "Password rotated; retest passed on 2026-12-10.",
    traffic_count: 0,
  },
  {
    finding_id: 103,
    id: 1003,
    vulnclass: "SQL Injection",
    name: "Error-based SQL injection in the site search API",
    severity: "high",
    status: "confirmed",
    verification_status: "unverified",
    summary: "The q parameter of /search is injectable and leaks the product table.",
    report: "A boolean and error-based payload both returned database errors.",
    task_id: 7,
    assets: [{ id: 3, type: "url", label: "https://shop.acme.com/search?q=" }],
    traffic_count: 1,
  },
  {
    finding_id: 104,
    id: 1004,
    vulnclass: "Unauthenticated RCE",
    name: "Unauthenticated Script Console remote command execution",
    severity: "critical",
    status: "in_progress",
    verification_status: "unverified",
    summary: "The Jenkins script console is exposed without authentication.",
    report: "A Groovy script executed id on the host.",
    task_id: 7,
    assets: [{ id: 4, type: "url", label: "http://10.10.10.20:8080/" }],
    traffic_count: 2,
  },
  {
    finding_id: 105,
    id: 1005,
    vulnclass: "Kerberoasting",
    name: "Kerberoasting of service account svc_sql",
    severity: "high",
    status: "pending",
    verification_status: "not_assessed",
    summary: "svc_sql has an SPN and a weak password; a ticket can be cracked offline.",
    report: "The service ticket was requested and cracked in 8 minutes.",
    task_id: 7,
    assets: [{ id: 5, type: "ip", label: "10.10.10.5" }],
    traffic_count: 0,
  },
];

const experimentFindings = [
  {
    finding_id: 201,
    id: 2001,
    vulnclass: "Weak JWT",
    name: "Weak JWT signing key in the experimental deployment",
    severity: "high",
    status: "open",
    verification_status: "not_assessed",
    summary: "The experimental build still uses the development JWT secret.",
    task_id: 8,
    assets: [{ id: 6, type: "url", label: "https://staging.shop.acme.com/" }],
  },
];

async function seedDemo(): Promise<void> {
  await seedBase();

  await ensureTarget({
    slug: "acme-billing-api",
    name: "Acme Billing API",
    kind: "repo",
    externalRef: "https://github.com/acme/billing-api",
    labels: ["owner:platform", "project:payments"],
    criticality: "critical",
    environment: "prod",
    owner: "platform",
  });
  await ensureTarget({
    slug: "shop.acme.com",
    name: "Acme Storefront",
    kind: "web",
    externalRef: "https://shop.acme.com",
    labels: ["owner:commerce", "project:storefront"],
    criticality: "high",
    environment: "prod",
    owner: "commerce",
  });
  await ensureCampaign("experiment/jwt-hardening", "JWT hardening experiment");

  const billingParsed = parseSixPhase(billingAudit);
  const billingRunOne = IngestEnvelopeSchema.parse(
    envelope(
      billingParsed.tool,
      "acme-billing-api",
      "main",
      "demo-billing-run-1",
      billingParsed.findings,
      "git:8f1c2d3",
    ),
  );
  const billingRunTwo = IngestEnvelopeSchema.parse(
    envelope(
      billingParsed.tool,
      "acme-billing-api",
      "main",
      "demo-billing-run-2",
      parseSixPhase(billingAudit.filter((finding) => finding.fingerprint !== "billing-path-traversal")).findings,
      "git:8f1c2d3",
    ),
  );
  await ingestEnvelope(billingRunOne, actor);
  await ingestEnvelope(billingRunTwo, actor);

  const artexParsed = parseArtex(artexFindings);
  await ingestEnvelope(
    IngestEnvelopeSchema.parse(
      envelope(artexParsed.tool, "shop.acme.com", "main", "demo-artex-main", artexParsed.findings, "artex:task:7", "partial"),
    ),
    actor,
  );

  const shopParsed = parseSixPhase(shopAudit);
  await ingestEnvelope(
    IngestEnvelopeSchema.parse(
      envelope(shopParsed.tool, "shop.acme.com", "main", "demo-shop-source", shopParsed.findings, "git:9a4b1c2"),
    ),
    actor,
  );

  const experimentParsed = parseArtex(experimentFindings);
  await ingestEnvelope(
    IngestEnvelopeSchema.parse(
      envelope(
        experimentParsed.tool,
        "shop.acme.com",
        "experiment/jwt-hardening",
        "demo-experiment-jwt",
        experimentParsed.findings,
        "artex:task:8",
        "partial",
      ),
    ),
    actor,
  );

  console.log("demo data seeded");
  console.log("login: ADMIN_EMAIL / ADMIN_PASSWORD from apps/hub/.env.local");
}

async function main() {
  try {
    await seedDemo();
  } finally {
    await getPool().end();
  }
}

const isDirectRun =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isDirectRun) {
  main().catch((error) => {
    console.error(error);
    process.exitCode = 1;
  });
}
