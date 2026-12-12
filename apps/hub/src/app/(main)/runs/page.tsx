import Link from "next/link";
import { listRuns } from "@/lib/catalog/service";
import { searchParamsFromRecord } from "@/lib/url";
import { Badge, Card, EmptyState, PageHeader, buttonClass } from "@/components/ui";
import { formatDate } from "@/lib/format";

export const dynamic = "force-dynamic";
export const metadata = { title: "Runs" };

function ingestCounts(summary: unknown): { created: number; updated: number; notDetected: number } {
  if (!summary || typeof summary !== "object") return { created: 0, updated: 0, notDetected: 0 };
  const ingest = (summary as Record<string, unknown>).ingest;
  if (!ingest || typeof ingest !== "object") return { created: 0, updated: 0, notDetected: 0 };
  const record = ingest as Record<string, unknown>;
  const number = (value: unknown) => (typeof value === "number" ? value : 0);
  return {
    created: number(record.created),
    updated: number(record.updated),
    notDetected: number(record.notDetected),
  };
}

export default async function RunsPage({
  searchParams,
}: {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const search = searchParamsFromRecord(await searchParams);
  const campaign = search.get("campaign") ?? "main";
  const result = await listRuns({ campaign, pageSize: 100 });

  return (
    <div>
      <PageHeader
        title="Runs"
        description={`Ingestion history for campaign ${campaign}. Every run records what was detected and what went missing.`}
        actions={
          <Link href="/findings" className={buttonClass("secondary", "sm")}>
            Back to findings
          </Link>
        }
      />

      {result.items.length ? (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[900px] text-left">
              <thead>
                <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
                  <th className="px-4 py-2.5">Run</th>
                  <th className="px-4 py-2.5">Tool</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Campaign</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Source ref</th>
                  <th className="px-4 py-2.5 text-right">Created</th>
                  <th className="px-4 py-2.5 text-right">Updated</th>
                  <th className="px-4 py-2.5 text-right">Not detected</th>
                  <th className="px-4 py-2.5 text-right">When</th>
                </tr>
              </thead>
              <tbody>
                {result.items.map((run) => {
                  const counts = ingestCounts(run.summary);
                  return (
                    <tr key={run.id} className="border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                      <td className="px-4 py-3">
                        <Link href={`/runs/${run.id}`} className="text-sm font-medium hover:text-accent">
                          {run.externalId}
                        </Link>
                        <div className="text-[11px] text-muted">{run.toolVersion ?? "—"}</div>
                      </td>
                      <td className="px-4 py-3 text-xs">{run.tool}</td>
                      <td className="px-4 py-3 text-xs">
                        <Link href={`/targets/${encodeURIComponent(run.target.slug)}`} className="hover:text-accent">
                          {run.target.slug}
                        </Link>
                      </td>
                      <td className="px-4 py-3 text-xs">{run.campaign.slug}</td>
                      <td className="px-4 py-3">
                        <Badge tone={run.status === "complete" ? "success" : run.status === "partial" ? "warning" : "critical"}>
                          {run.status}
                        </Badge>
                      </td>
                      <td className="max-w-[220px] truncate px-4 py-3 text-xs text-muted">{run.sourceRef ?? "—"}</td>
                      <td className="px-4 py-3 text-right text-sm tabular-nums">{counts.created}</td>
                      <td className="px-4 py-3 text-right text-sm tabular-nums">{counts.updated}</td>
                      <td className="px-4 py-3 text-right text-sm tabular-nums">{counts.notDetected}</td>
                      <td className="px-4 py-3 text-right text-[11px] text-faint">{formatDate(run.createdAt)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </Card>
      ) : (
        <EmptyState
          title={`No runs in ${campaign}`}
          description="Ingest a findings file with the CLI to create a run."
          action={
            <code className="rounded-lg bg-ink px-3 py-2 text-xs text-white">
              secure-hub ingest audit findings.json --target &lt;slug&gt; --campaign {campaign}
            </code>
          }
        />
      )}
    </div>
  );
}
