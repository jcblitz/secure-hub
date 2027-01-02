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
import { getQueueLaneCounts, listQueue } from "@/lib/decisions/service";
import { queueFiltersFromSearchParams } from "@/lib/decisions/filters";
import { PriorityQueueTable } from "@/components/priority-queue-table";
import { listLabels, listTargets } from "@/lib/catalog/service";
import { filtersFromSearchParams } from "@/lib/findings/filters";
import { searchParamsFromRecord, withSearchParams } from "@/lib/url";
import { Badge, Card, EmptyState, PageHeader, StatCard, buttonClass, inputClass, selectClass } from "@/components/ui";
import { FilterBar } from "@/components/filter-bar";
import { FindingsTable } from "@/components/findings-table";
import { Pagination } from "@/components/pagination";

export const dynamic = "force-dynamic";

export const metadata = { title: "Findings" };

const VIEWS = [
  { id: "queue", label: "Priority queue" },
  { id: "findings", label: "All findings" },
  { id: "targets", label: "By target" },
  { id: "labels", label: "By label" },
];

const LANE_CARDS = [
  { id: "act_now", label: "Act now", accent: "text-critical" },
  { id: "fix_now", label: "Fix now", accent: "text-high" },
  { id: "verify", label: "Verify", accent: "text-accent-ink" },
  { id: "validate", label: "Validate", accent: "text-medium" },
  { id: "plan", label: "Plan", accent: "text-ink" },
  { id: "monitor", label: "Monitor", accent: "text-muted" },
];

export default async function FindingsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const params = searchParamsFromRecord(await searchParams);
  const requestedView = params.get("view");
  const view = VIEWS.some((entry) => entry.id === requestedView) ? requestedView! : "queue";
  const filters = filtersFromSearchParams(params);
  const queueFilters = queueFiltersFromSearchParams(params);

  const [result, stats, targets, labels, tools, targetRows, labelRows, queueResult, laneCounts] = await Promise.all([
    listFindings(filters),
    getFindingStats(filters),
    getTargetsForFilter(),
    getLabelsForFilter(),
    getToolsForFilter(),
    listTargets(filters.campaign),
    listLabels(filters.campaign),
    view === "queue" ? listQueue(queueFilters) : Promise.resolve(null),
    view === "queue" ? getQueueLaneCounts({ ...queueFilters, lanes: undefined }) : Promise.resolve(null),
  ]);

  const totals = stats ?? {
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
    unscored: 0,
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
  const activeLane = params.get("lane");
  const hasQueueFilters = Boolean(
    activeLane || params.get("target") || params.get("criticality") || params.get("environment") || params.get("owner") || params.get("include_accept"),
  );

  return (
    <div>
      <PageHeader
        title="Findings"
        description={
          view === "queue"
            ? "Decide what to fix first. Each vulnerability carries an explainable lane, owner, due date, and next action."
            : "Inspect every per-tool finding and its triage and verification history."
        }
        actions={
          <>
            <Link
              href={`/api/v1/findings/export?${exportQuery}`}
              className={buttonClass("secondary", "sm")}
              prefetch={false}
            >
              <Download size={14} /> Export findings JSON
            </Link>
            <Link href="/targets" className={buttonClass("primary", "sm")}>
              Manage targets
            </Link>
          </>
        }
      />

      <div className="mb-3 flex flex-wrap items-center gap-1 rounded-xl border border-line bg-surface p-1">
        {VIEWS.map((entry) => {
          const active = view === entry.id;
          return (
            <Link
              key={entry.id}
              href={`/findings${withSearchParams(params, { view: entry.id === "queue" ? null : entry.id, page: null })}`}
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

      {view === "queue" ? (
        <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
          {LANE_CARDS.map((lane) => {
            const active = activeLane === lane.id;
            const href = `/findings${withSearchParams(params, {
              lane: active ? null : lane.id,
              page: null,
            })}`;
            return (
              <Link
                key={lane.id}
                href={href}
                aria-label={active ? `Clear ${lane.label} filter` : `Filter queue to ${lane.label}`}
                aria-current={active ? "true" : undefined}
                className={clsx(
                  "block rounded-xl transition-shadow hover:shadow-[0_2px_8px_rgba(16,24,40,0.08)] focus:outline-none focus-visible:ring-2 focus-visible:ring-accent",
                  active ? "ring-2 ring-accent" : "",
                )}
              >
                <StatCard label={lane.label} value={laneCounts?.[lane.id] ?? 0} accent={lane.accent} />
              </Link>
            );
          })}
        </div>
      ) : (
        <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
          <StatCard label="Total findings" value={totals.total} icon={<Layers size={16} />} />
          <StatCard label="Open" value={openCount} icon={<CircleDot size={16} />} accent="text-medium" />
          <StatCard label="Critical" value={totals.critical} icon={<Siren size={16} />} accent="text-critical" />
          <StatCard label="High" value={totals.high} icon={<AlertTriangle size={16} />} accent="text-high" />
          <StatCard label="Medium" value={totals.medium} icon={<AlertCircle size={16} />} accent="text-medium" />
          <StatCard label="Low" value={totals.low} icon={<Info size={16} />} accent="text-low" />
          {totals.unscored ? (
            <StatCard label="Unscored" value={totals.unscored} icon={<Info size={16} />} accent="text-muted" />
          ) : null}
        </div>
      )}

      {view === "queue" ? (
        <>
          <form
            method="get"
            action="/findings"
            className="mb-4 rounded-xl border border-line bg-surface p-3 shadow-[0_1px_2px_rgba(16,24,40,0.03)]"
          >
            <input type="hidden" name="view" value="queue" />
            {params.get("campaign") ? <input type="hidden" name="campaign" value={params.get("campaign")!} /> : null}
            <div className="flex flex-wrap items-center gap-2">
              <select name="lane" aria-label="Filter by lane" defaultValue={params.get("lane") ?? ""} className={selectClass}>
                <option value="">All active lanes</option>
                {["act_now", "fix_now", "verify", "validate", "plan", "monitor", "accept"].map((lane) => (
                  <option key={lane} value={lane}>{lane.replaceAll("_", " ")}</option>
                ))}
              </select>
              <select name="target" aria-label="Filter by target" defaultValue={params.get("target") ?? ""} className={selectClass}>
                <option value="">All targets</option>
                {targets.map((target) => (
                  <option key={target.slug} value={target.slug}>{target.slug}</option>
                ))}
              </select>
              <select name="criticality" aria-label="Filter by criticality" defaultValue={params.get("criticality") ?? ""} className={selectClass}>
                <option value="">Any criticality</option>
                {["critical", "high", "medium", "low", "unknown"].map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
              <select name="environment" aria-label="Filter by environment" defaultValue={params.get("environment") ?? ""} className={selectClass}>
                <option value="">Any environment</option>
                {["prod", "staging", "dev", "test", "unknown"].map((value) => (
                  <option key={value} value={value}>{value}</option>
                ))}
              </select>
              <input
                name="owner"
                aria-label="Filter by owner"
                defaultValue={params.get("owner") ?? ""}
                placeholder="Owner"
                className={`${inputClass} max-w-[180px]`}
              />
              <button type="submit" className={buttonClass("primary", "sm")}>
                Apply
              </button>
              {hasQueueFilters ? (
                <Link
                  href={`/findings${withSearchParams(params, {
                    lane: null,
                    target: null,
                    criticality: null,
                    environment: null,
                    owner: null,
                    include_accept: null,
                    page: null,
                  })}`}
                  className={buttonClass("ghost", "sm")}
                >
                  Clear filters
                </Link>
              ) : null}
              <label className="ml-auto flex items-center gap-1.5 text-xs text-muted">
                <input type="checkbox" name="include_accept" value="true" defaultChecked={params.get("include_accept") === "true"} />
                Show accept lane
              </label>
            </div>
          </form>
          {queueResult && queueResult.items.length ? (
            <>
              <PriorityQueueTable items={queueResult.items} params={params} />
              <Pagination
                total={queueResult.total}
                page={queueResult.page}
                pageSize={queueResult.pageSize}
                params={params}
              />
            </>
          ) : (
            <EmptyState
              title="No prioritized vulnerabilities"
              description="Ingest a run or clear filters to populate the decision queue."
              action={
                <code className="rounded-lg bg-ink px-3 py-2 text-xs text-white">
                  secure-hub ingest audit findings.json --target &lt;slug&gt;
                </code>
              }
            />
          )}
        </>
      ) : null}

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
              unscored: totals.unscored,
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
                        href={`/findings${withSearchParams(params, { view: "findings", label: label.name, page: null })}`}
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
