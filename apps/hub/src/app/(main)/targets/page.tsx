import Link from "next/link";
import { ArrowUpRight } from "lucide-react";
import { clsx } from "clsx";
import { listTargets } from "@/lib/catalog/service";
import { searchParamsFromRecord } from "@/lib/url";
import { Badge, Card, EmptyState, PageHeader } from "@/components/ui";
import { TargetForm } from "@/components/target-form";

export const dynamic = "force-dynamic";
export const metadata = { title: "Targets" };

export default async function TargetsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const search = searchParamsFromRecord(await searchParams);
  const campaign = search.get("campaign") ?? "main";
  const targets = await listTargets(campaign);

  return (
    <div>
      <PageHeader
        title="Targets"
        description="Repositories and infrastructure assets under test. Labels group targets by owner, project or anything else."
      />
      <Card className="mb-4 p-4">
        <TargetForm />
      </Card>

      {targets.length ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left">
              <thead>
                <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Kind</th>
                  <th className="px-4 py-2.5">Labels</th>
                  <th className="px-4 py-2.5 text-right">Total</th>
                  <th className="px-4 py-2.5 text-right">Open</th>
                  <th className="px-4 py-2.5 text-right">Critical</th>
                  <th className="px-4 py-2.5 text-right">High</th>
                  <th className="px-4 py-2.5 text-right">Not detected</th>
                  <th className="w-8 px-2 py-2.5" />
                </tr>
              </thead>
              <tbody>
                {targets.map((target) => (
                  <tr key={target.id} className="group border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                    <td className="px-4 py-3">
                      <Link href={`/targets/${encodeURIComponent(target.slug)}`} className="text-sm font-medium hover:text-accent">
                        {target.slug}
                      </Link>
                      <div className="max-w-[280px] truncate text-[11px] text-muted">{target.name}</div>
                    </td>
                    <td className="px-4 py-3">
                      <Badge>{target.kind}</Badge>
                    </td>
                    <td className="px-4 py-3">
                      <div className="flex max-w-[260px] flex-wrap gap-1">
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
                    <td className={clsx("px-4 py-3 text-right text-sm tabular-nums", target.stats.high ? "font-semibold text-high" : "")}>
                      {target.stats.high}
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
      ) : (
        <EmptyState
          title="No targets yet"
          description="Create a target above, or let the CLI create one during ingestion with --create-target."
        />
      )}
    </div>
  );
}
