import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, ExternalLink, GitBranch } from "lucide-react";
import { getCampaignOptions, getTarget, listRuns } from "@/lib/catalog/service";
import { getFindingStats, listFindings } from "@/lib/findings/service";
import { filtersFromSearchParams } from "@/lib/findings/filters";
import { ApiError } from "@/lib/http";
import { searchParamsFromRecord } from "@/lib/url";
import { Badge, Card, EmptyState, KeyValue, PageHeader, SectionTitle, StatCard, buttonClass } from "@/components/ui";
import { FindingsTable } from "@/components/findings-table";
import { ImportFindings } from "@/components/import-findings";
import { LabelsEditor } from "@/components/labels-editor";
import { formatDate, formatRelative } from "@/lib/format";

export const dynamic = "force-dynamic";

export default async function TargetDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ slug: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { slug } = await params;
  const search = searchParamsFromRecord(await searchParams);
  const campaign = search.get("campaign") ?? "main";

  let target: Awaited<ReturnType<typeof getTarget>>;
  try {
    target = await getTarget(slug);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }

  const filters = filtersFromSearchParams(search);
  filters.target = slug;
  filters.campaign = campaign;
  filters.pageSize = 20;
  const [result, stats, runs, campaignOptions] = await Promise.all([
    listFindings(filters),
    getFindingStats({ target: slug, campaign }),
    listRuns({ target: slug, campaign, pageSize: 10 }),
    getCampaignOptions(),
  ]);
  const totals = stats ?? {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    open: 0,
    confirmed: 0,
    inProgress: 0,
    fixed: 0,
    resolved: 0,
    notDetected: 0,
    verified: 0,
  };

  return (
    <div>
      <Link href="/targets" className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink">
        <ArrowLeft size={14} /> All targets
      </Link>

      <PageHeader
        title={target.name}
        description={target.slug}
        actions={
          <>
            <Badge>{target.kind}</Badge>
            {target.externalRef ? (
              <a
                href={target.externalRef}
                target="_blank"
                rel="noreferrer noopener"
                className={buttonClass("secondary", "sm")}
              >
                <ExternalLink size={13} /> External reference
              </a>
            ) : null}
            <Link
              href={`/findings?view=findings&target=${encodeURIComponent(slug)}&campaign=${encodeURIComponent(campaign)}`}
              className={buttonClass("primary", "sm")}
            >
              View all findings
            </Link>
          </>
        }
      />

      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Total" value={totals.total} />
        <StatCard label="Open" value={totals.open + totals.confirmed + totals.inProgress} accent="text-medium" />
        <StatCard label="Critical" value={totals.critical} accent="text-critical" />
        <StatCard label="High" value={totals.high} accent="text-high" />
        <StatCard label="Fixed" value={totals.fixed} accent="text-success" />
        <StatCard label="Not detected" value={totals.notDetected} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <div className="space-y-4">
          <Card className="p-5">
            <SectionTitle>Findings in {campaign}</SectionTitle>
            <div className="mt-3">
              {result.items.length ? (
                <FindingsTable items={result.items} params={search} />
              ) : (
                <EmptyState
                  title="No findings in this campaign"
                  description="Switch campaigns above, or ingest a run for this target."
                />
              )}
            </div>
          </Card>

          <Card className="p-5">
            <SectionTitle>Recent runs</SectionTitle>
            {runs.items.length ? (
              <div className="mt-2 divide-y divide-line">
                {runs.items.map((run) => (
                  <div key={run.id} className="flex items-center justify-between gap-3 py-2.5">
                    <div className="min-w-0">
                      <Link href={`/runs/${run.id}`} className="text-sm font-medium hover:text-accent">
                        {run.externalId}
                      </Link>
                      <p className="text-[11px] text-muted">
                        {run.tool} · {run.campaign.slug}
                        {run.sourceRef ? ` · ${run.sourceRef}` : ""}
                      </p>
                    </div>
                    <div className="flex shrink-0 items-center gap-2">
                      <Badge tone={run.status === "complete" ? "success" : run.status === "partial" ? "warning" : "critical"}>
                        {run.status}
                      </Badge>
                      <span className="text-[11px] text-faint">{formatRelative(run.createdAt)}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-xs text-faint">No runs recorded.</p>
            )}
          </Card>
        </div>

        <div className="space-y-4">
          <ImportFindings targetSlug={slug} campaigns={campaignOptions} defaultCampaign={campaign} />

          <Card className="p-4">
            <SectionTitle>Labels</SectionTitle>
            <div className="mt-3">
              <LabelsEditor slug={slug} labels={target.labels} />
            </div>
          </Card>

          <Card className="p-4">
            <SectionTitle>Overview</SectionTitle>
            <div className="mt-2 divide-y divide-line">
              <KeyValue label="Slug">{target.slug}</KeyValue>
              <KeyValue label="Kind">{target.kind}</KeyValue>
              <KeyValue label="Criticality">{target.criticality}</KeyValue>
              <KeyValue label="Environment">{target.environment}</KeyValue>
              <KeyValue label="Owner">{target.owner ?? "—"}</KeyValue>
              <KeyValue label="Description">{target.description ?? "—"}</KeyValue>
              <KeyValue label="Created">{formatDate(target.createdAt)}</KeyValue>
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center justify-between">
              <SectionTitle>Campaigns</SectionTitle>
              <GitBranch size={14} className="text-faint" />
            </div>
            {target.campaigns.length ? (
              <div className="mt-2 divide-y divide-line">
                {target.campaigns.map((entry) => (
                  <div key={entry.campaignId} className="flex items-center justify-between gap-2 py-2">
                    <Link
                      href={`/targets/${encodeURIComponent(slug)}?campaign=${encodeURIComponent(entry.slug)}`}
                      className="text-sm hover:text-accent"
                    >
                      {entry.slug}
                    </Link>
                    <span className="text-[11px] text-muted">
                      {entry.total} findings · {entry.critical} critical
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-xs text-faint">No campaign data yet.</p>
            )}
          </Card>
        </div>
      </div>
    </div>
  );
}
