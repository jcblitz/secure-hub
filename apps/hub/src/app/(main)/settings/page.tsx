import { getSession } from "@/lib/auth/session";
import { listApiTokens } from "@/lib/auth/tokens";
import { getRuntimeSettings } from "@/lib/catalog/service";
import { Card, PageHeader, SectionTitle } from "@/components/ui";
import { SettingsForm } from "@/components/settings-form";
import { TokenManager } from "@/components/token-manager";
import { PolicyEditor } from "@/components/policy-editor";
import { getActivePolicy } from "@/lib/decisions/policy";
import { listIntelSyncs } from "@/lib/intel/service";
import { Badge } from "@/components/ui";

export const dynamic = "force-dynamic";
export const metadata = { title: "Settings" };

export default async function SettingsPage() {
  const [session, tokens, settings, policy, intelSyncs] = await Promise.all([
    getSession(),
    listApiTokens(),
    getRuntimeSettings(),
    getActivePolicy(),
    listIntelSyncs(),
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
            <div className="flex items-center justify-between gap-2">
              <SectionTitle>Decision policy</SectionTitle>
              <Badge tone="neutral">{policy.id} v{policy.version}</Badge>
            </div>
            <p className="mt-1 text-xs text-muted">
              Saving validates the policy, increments its version, and recomputes every decision packet.
            </p>
            <div className="mt-3">
              <PolicyEditor initialPolicy={policy} />
            </div>
          </Card>

          <Card className="p-5">
            <SectionTitle>Exploit intel sync</SectionTitle>
            {intelSyncs.length ? (
              <table className="mt-3 w-full text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-wider text-faint">
                    <th className="px-2 py-1.5">Source</th>
                    <th className="px-2 py-1.5">Last success</th>
                    <th className="px-2 py-1.5">As of</th>
                    <th className="px-2 py-1.5">Records</th>
                    <th className="px-2 py-1.5">Error</th>
                  </tr>
                </thead>
                <tbody>
                  {intelSyncs.map((sync) => (
                    <tr key={sync.source} className="border-b border-line last:border-0">
                      <td className="px-2 py-1.5 font-medium">{sync.source}</td>
                      <td className="px-2 py-1.5 text-muted">{sync.lastSuccessAt.toISOString().slice(0, 19).replace("T", " ")}</td>
                      <td className="px-2 py-1.5 text-muted">{sync.asOfDate ?? "—"}</td>
                      <td className="px-2 py-1.5 text-muted">{sync.recordCount}</td>
                      <td className="px-2 py-1.5 text-critical">{sync.lastError ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <p className="mt-2 text-xs text-faint">No intel sync has run yet. Run <code>npm run intel:sync</code>.</p>
            )}
          </Card>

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
