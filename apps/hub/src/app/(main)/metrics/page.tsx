import { getMetrics } from "@/lib/metrics/service";
import { Card, PageHeader, SectionTitle, StatCard } from "@/components/ui";
import { searchParamsFromRecord } from "@/lib/url";

export const dynamic = "force-dynamic";
export const metadata = { title: "Metrics" };

function formatRate(value: number | null): string {
  if (value === null) return "N/A";
  return `${(value * 100).toFixed(1)}%`;
}

function formatNumber(value: number | null, digits = 1): string {
  if (value === null) return "N/A";
  return value.toFixed(digits);
}

export default async function MetricsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = searchParamsFromRecord(await searchParams);
  const metrics = await getMetrics({
    campaign: params.get("campaign")?.trim() || undefined,
    target: params.get("target")?.trim() || undefined,
  });

  return (
    <div>
      <PageHeader
        title="Metrics"
        description="Program effectiveness, verification quality, and queue actionability. Use these to check whether prioritization is reducing real risk and whether fixes stay fixed."
      />

      <section className="mb-6">
        <div className="mb-2">
          <h2 className="text-sm font-semibold text-ink">Outcome</h2>
          <p className="text-xs text-muted">Did prioritized work actually reduce risk, and did verified fixes hold?</p>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Verified fix rate" value={formatRate(metrics.verified_fix_rate)} accent="text-success" />
          <StatCard label="False closure rate" value={formatRate(metrics.false_closure_rate)} accent="text-critical" />
          <StatCard label="Reopen rate" value={formatRate(metrics.reopen_rate)} accent="text-high" />
          <StatCard label="KEV/exposed MTTR (h)" value={formatNumber(metrics.kev_exposed_mttm_hours)} />
          <StatCard label="Risk-weighted resolved" value={formatNumber(metrics.risk_weighted_resolved, 2)} />
          <StatCard
            label="Risk reduced / effort hour"
            value={
              metrics.weighted_risk_per_effort_hour === null
                ? "—"
                : formatNumber(metrics.weighted_risk_per_effort_hour, 2)
            }
          />
          <StatCard label="Effort hours recorded" value={formatNumber(metrics.effort_hours_recorded, 2)} />
          <StatCard label="Effort coverage" value={formatRate(metrics.effort_coverage_percent)} />
        </div>
      </section>

      <section className="mb-6">
        <div className="mb-2">
          <h2 className="text-sm font-semibold text-ink">Queue quality</h2>
          <p className="text-xs text-muted">Can an operator or agent pick up the top of the queue and act without more digging?</p>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Active vulnerabilities" value={metrics.active_vulnerabilities} />
          <StatCard label="Queue owner coverage" value={formatRate(metrics.queue_owner_coverage)} />
          <StatCard label="Queue action coverage" value={formatRate(metrics.queue_action_coverage)} />
          <StatCard label="Enrichment coverage" value={formatRate(metrics.enrichment_coverage)} />
        </div>
      </section>

      <section className="mb-6">
        <div className="mb-2">
          <h2 className="text-sm font-semibold text-ink">Volume and deduplication</h2>
          <p className="text-xs text-muted">How much unique work sits behind the raw finding stream, and how old is open work?</p>
        </div>
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <StatCard label="Vulnerabilities total" value={metrics.vulnerabilities_total} />
          <StatCard label="Raw / unique ratio" value={metrics.raw_to_unique_ratio ?? "—"} />
          <StatCard label="Merge precision" value={formatRate(metrics.merge_precision)} />
          <StatCard label="Median open age (h)" value={formatNumber(metrics.median_open_finding_age_hours)} />
        </div>
      </section>

      <div className="grid gap-4 xl:grid-cols-2">
        <Card className="p-5">
          <SectionTitle>Definitions and caveats</SectionTitle>
          <ul className="mt-3 space-y-1.5 text-xs leading-5 text-muted">
            {metrics.caveats.map((caveat, index) => (
              <li key={index}>• {caveat}</li>
            ))}
            <li>
              • Merge counts: {metrics.merge_counts.merges} merges, {metrics.merge_counts.splits} splits.
            </li>
            <li>
              • KEV/exposed resolved: {metrics.kev_exposed_resolved_count} of {metrics.kev_exposed_count}.
            </li>
          </ul>
        </Card>
        <Card className="p-5">
          <SectionTitle>Window</SectionTitle>
          <div className="mt-3 space-y-1 text-xs text-muted">
            <p>From: {metrics.window.from}</p>
            <p>To: {metrics.window.to}</p>
            <p>Campaign: {metrics.window.scope.campaign ?? "all"}</p>
            <p>Target: {metrics.window.scope.target ?? "all"}</p>
            <p>Metrics version: {metrics.metrics_version}</p>
          </div>
        </Card>
      </div>
    </div>
  );
}
