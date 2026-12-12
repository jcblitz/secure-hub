import Link from "next/link";
import { GitBranch } from "lucide-react";
import { listCampaigns } from "@/lib/catalog/service";
import { Badge, Card, EmptyState, PageHeader, SectionTitle } from "@/components/ui";
import { CampaignForm } from "@/components/campaign-form";

export const dynamic = "force-dynamic";
export const metadata = { title: "Campaigns" };

export default async function CampaignsPage() {
  const campaigns = await listCampaigns();
  return (
    <div>
      <PageHeader
        title="Campaigns"
        description="Campaigns work like branches: findings in a campaign are isolated from main and from each other."
      />

      <Card className="mb-4 p-4">
        <SectionTitle>Create campaign</SectionTitle>
        <div className="mt-3">
          <CampaignForm />
        </div>
      </Card>

      {campaigns.length ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left">
              <thead>
                <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                  <th className="px-4 py-2.5">Campaign</th>
                  <th className="px-4 py-2.5">Description</th>
                  <th className="px-4 py-2.5 text-right">Targets</th>
                  <th className="px-4 py-2.5 text-right">Findings</th>
                  <th className="px-4 py-2.5 text-right">Open</th>
                  <th className="px-4 py-2.5 text-right">Critical</th>
                  <th className="px-4 py-2.5" />
                </tr>
              </thead>
              <tbody>
                {campaigns.map((campaign) => (
                  <tr key={campaign.id} className="border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                    <td className="px-4 py-3">
                      <div className="flex items-center gap-2">
                        <GitBranch size={14} className="text-faint" />
                        <span className="text-sm font-medium">{campaign.slug}</span>
                        {campaign.isDefault ? <Badge tone="accent">default</Badge> : null}
                      </div>
                      <div className="text-[11px] text-muted">{campaign.name}</div>
                    </td>
                    <td className="max-w-[360px] px-4 py-3 text-xs text-muted">
                      {campaign.description ?? "—"}
                    </td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{campaign.stats.targets}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{campaign.stats.total}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{campaign.stats.open}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{campaign.stats.critical}</td>
                    <td className="px-4 py-3 text-right">
                      <Link
                        href={`/findings?campaign=${encodeURIComponent(campaign.slug)}`}
                        className="text-xs font-medium text-accent hover:underline"
                      >
                        View findings
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : (
        <EmptyState title="No campaigns" description="The main campaign should be created automatically on first boot." />
      )}
    </div>
  );
}
