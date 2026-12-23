import { getSession } from "@/lib/auth/session";
import { listApiTokens } from "@/lib/auth/tokens";
import { getRuntimeSettings } from "@/lib/catalog/service";
import { Card, PageHeader, SectionTitle } from "@/components/ui";
import { SettingsForm } from "@/components/settings-form";
import { TokenManager } from "@/components/token-manager";

export const dynamic = "force-dynamic";
export const metadata = { title: "Settings" };

export default async function SettingsPage() {
  const [session, tokens, settings] = await Promise.all([
    getSession(),
    listApiTokens(),
    getRuntimeSettings(),
  ]);

  return (
    <div>
      <PageHeader
        title="Settings"
        description="Operator account, API tokens and runtime configuration."
      />

      <div className="grid gap-4 xl:grid-cols-2">
        <div className="space-y-4">
          <Card className="p-5">
            <SectionTitle>Operator</SectionTitle>
            <p className="mt-2 text-sm">
              Signed in as <span className="font-medium">{session?.email ?? "unknown"}</span>
            </p>
            <p className="mt-1 text-xs text-muted">
              The operator account is seeded from <code className="rounded bg-canvas px-1">ADMIN_EMAIL</code> and{" "}
              <code className="rounded bg-canvas px-1">ADMIN_PASSWORD</code> on first seed. This build is
              single-operator by design.
            </p>
          </Card>

          <TokenManager
            tokens={tokens.map((token) => ({
              id: token.id,
              name: token.name,
              prefix: token.prefix,
              scopes: token.scopes,
              createdAt: (token.createdAt instanceof Date
                ? token.createdAt
                : new Date(token.createdAt)
              ).toISOString(),
              lastUsedAt: token.lastUsedAt
                ? (token.lastUsedAt instanceof Date ? token.lastUsedAt : new Date(token.lastUsedAt)).toISOString()
                : null,
              revokedAt: token.revokedAt
                ? (token.revokedAt instanceof Date ? token.revokedAt : new Date(token.revokedAt)).toISOString()
                : null,
            }))}
          />
        </div>

        <div className="space-y-4">
          <SettingsForm artexBaseUrl={settings.artexBaseUrl} publicBaseUrl={settings.publicBaseUrl} />

          <Card className="p-5">
            <SectionTitle>Ingestion quick reference</SectionTitle>
            <div className="mt-3 space-y-3 text-xs">
              <div>
                <p className="font-medium text-ink">security-audit-skill</p>
                <pre className="mt-1 overflow-x-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
{`secure-hub ingest audit findings.json \\
  --target acme-billing-api \\
  --campaign main`}
                </pre>
              </div>
              <div>
                <p className="font-medium text-ink">ARTEX</p>
                <pre className="mt-1 overflow-x-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
{`secure-hub ingest artex --task 42 \\
  --target shop.acme.com \\
  --artex-url http://localhost:8787 \\
  --artex-token "$ARTEX_TOKEN"`}
                </pre>
              </div>
              <div>
                <p className="font-medium text-ink">Aikido</p>
                <pre className="mt-1 overflow-x-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
{`secure-hub ingest aikido aikido-findings.json \\
  --target acme-billing-api`}
                </pre>
              </div>
              <div>
                <p className="font-medium text-ink">Trivy</p>
                <pre className="mt-1 overflow-x-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
{`secure-hub ingest trivy trivy-report.json \\
  --target acme-billing-api`}
                </pre>
              </div>
              <p className="text-muted">
                The same operations are available over REST at{" "}
                <code className="rounded bg-canvas px-1">POST /api/v1/ingest/runs</code>.
              </p>
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
