import Link from "next/link";
import {
  AlertCircle,
  AlertTriangle,
  ArrowUpRight,
  CircleDot,
  Download,
  Info,
  Layers,
  Siren,
} from "lucide-react";
import { clsx } from "clsx";
import { getFindingStats, listFindings, getTargetsForFilter, getLabelsForFilter, getToolsForFilter } from "@/lib/findings/service";
import { listLabels, listTargets } from "@/lib/catalog/service";
import { filtersFromSearchParams } from "@/lib/findings/filters";
import { searchParamsFromRecord, withSearchParams } from "@/lib/url";
import { Badge, Card, EmptyState, PageHeader, StatCard, buttonClass } from "@/components/ui";
import { FilterBar } from "@/components/filter-bar";
import { FindingsTable } from "@/components/findings-table";
import { Pagination } from "@/components/pagination";

export const dynamic = "force-dynamic";

export const metadata = { title: "Findings" };

const VIEWS = [
  { id: "findings", label: "All findings" },
  { id: "targets", label: "By target" },
  { id: "labels", label: "By label" },
];

export default async function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = searchParamsFromRecord(await searchParams);
  const view = params.get("view") ?? "findings";
  const filters = filtersFromSearchParams(params);

  const [result, stats, targets, labels, tools, targetRows, labelRows] = await Promise.all([
    listFindings(filters),
    getFindingStats(filters),
    getTargetsForFilter(),
    getLabelsForFilter(),
    getToolsForFilter(),
    listTargets(filters.campaign),
    listLabels(filters.campaign),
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
  const openCount = totals.open + totals.confirmed + totals.inProgress;
  const exportQuery = params.toString();

  return (
    <div>
      <PageHeader
        title="Findings"
        description="Cross-tool vulnerability overview for this campaign."
        actions={
          <>
            <Link
              href={`/api/v1/findings/export?${exportQuery}`}
              className={buttonClass("secondary", "sm")}
              prefetch={false}
            >
              <Download size={14} /> Export JSON
            </Link>
            <Link href="/targets" className={buttonClass("primary", "sm")}>
              Manage targets
            </Link>
          </>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-1 rounded-xl border border-line bg-surface p-1">
        {VIEWS.map((entry) => {
          const active = view === entry.id || (entry.id === "findings" && !params.get("view"));
          return (
            <Link
              key={entry.id}
              href={withSearchParams(params, { view: entry.id === "findings" ? null : entry.id, page: null })}
              className={clsx(
                "rounded-lg px-3 py-1.5 text-xs font-medium transition-colors",
                active ? "bg-accent-soft text-accent-ink" : "text-muted hover:bg-canvas hover:text-ink",
              )}
            >
              {entry.label}
            </Link>
          );
        })}
      </div>

      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Total findings" value={totals.total} icon={<Layers size={16} />} />
        <StatCard label="Open" value={openCount} icon={<CircleDot size={16} />} accent="text-medium" />
        <StatCard label="Critical" value={totals.critical} icon={<Siren size={16} />} accent="text-critical" />
        <StatCard label="High" value={totals.high} icon={<AlertTriangle size={16} />} accent="text-high" />
        <StatCard label="Medium" value={totals.medium} icon={<AlertCircle size={16} />} accent="text-medium" />
        <StatCard label="Low" value={totals.low} icon={<Info size={16} />} accent="text-low" />
      </div>

      {view === "findings" ? (
        <>
          <FilterBar
            params={params}
            targets={targets}
            labels={labels}
            tools={tools}
            severities={{
              critical: totals.critical,
              high: totals.high,
              medium: totals.medium,
              low: totals.low,
              info: totals.info,
            }}
          />
          {result.items.length ? (
            <>
              <FindingsTable items={result.items} params={params} />
              <Pagination
                total={result.total}
                page={result.page}
                pageSize={result.pageSize}
                params={params}
              />
            </>
          ) : (
            <EmptyState
              title="No findings match these filters"
              description={
                params.toString()
                  ? "Try clearing filters or switching campaigns."
                  : "Ingest an audit or ARTEX export to populate the hub."
              }
              action={
                <code className="rounded-lg bg-ink px-3 py-2 text-xs text-white">
                  secure-hub ingest audit findings.json --target &lt;slug&gt;
                </code>
              }
            />
          )}
        </>
      ) : null}

      {view === "targets" ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left">
              <thead>
                <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Kind</th>
                  <th className="px-4 py-2.5">Labels</th>
                  <th className="px-4 py-2.5 text-right">Total</th>
                  <th className="px-4 py-2.5 text-right">Open</th>
                  <th className="px-4 py-2.5 text-right">Critical</th>
                  <th className="px-4 py-2.5 text-right">Not detected</th>
                  <th className="w-8 px-2 py-2.5" />
                </tr>
              </thead>
              <tbody>
                {targetRows.map((target) => (
                  <tr key={target.id} className="group border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                    <td className="px-4 py-3">
                      <Link href={`/targets/${encodeURIComponent(target.slug)}`} className="text-sm font-medium hover:text-accent">
                        {target.slug}
                      </Link>
                      <div className="text-[11px] text-muted">{target.name}</div>
                    </td>
                    <td className="px-4 py-3">
                      <Badge>{target.kind}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex flex-wrap gap-1">
                        {target.labels.length ? (
                          target.labels.map((label) => (
                            <span key={label.name} className="rounded bg-canvas px-1.5 py-0.5 text-[10px] text-muted">
                              {label.name}
                            </span>
                          ))
                        ) : (
                          <span className="text-xs text-faint">—</span>
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{target.stats.total}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{target.stats.open}</td>
                    <td className={clsx("px-4 py-3 text-right text-sm tabular-nums", target.stats.critical ? "font-semibold text-critical" : "")}>
                      {target.stats.critical}
                    </td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{target.stats.notDetected}</td>
                    <td className="px-2 py-3">
                      <Link href={`/targets/${encodeURIComponent(target.slug)}`} className="text-faint opacity-0 group-hover:opacity-100" aria-label={`Open ${target.slug}`}>
                        <ArrowUpRight size={15} />
                      </Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      {view === "labels" ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-left">
              <thead>
                <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                  <th className="px-4 py-2.5">Label</th>
                  <th className="px-4 py-2.5 text-right">Targets</th>
                  <th className="px-4 py-2.5 text-right">Findings</th>
                  <th className="px-4 py-2.5">Filter</th>
                </tr>
              </thead>
              <tbody>
                {labelRows.map((label) => (
                  <tr key={label.id} className="border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                    <td className="px-4 py-3 text-sm font-medium">{label.name}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{label.targetCount}</td>
                    <td className="px-4 py-3 text-right text-sm tabular-nums">{label.findingCount}</td>
                    <td className="px-4 py-3">
                      <Link
                        href={`/findings${withSearchParams(params, { view: null, label: label.name, page: null })}`}
                        className={buttonClass("secondary", "sm")}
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
      ) : null}
    </div>
  );
}
