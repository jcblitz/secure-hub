import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, Download } from "lucide-react";
import { getRun } from "@/lib/catalog/service";
import { ApiError } from "@/lib/http";
import { Badge, Card, KeyValue, PageHeader, SectionTitle, StatCard } from "@/components/ui";
import { SeverityBadge, StatusBadge } from "@/components/ui";
import { formatBytes, formatDate } from "@/lib/format";

export const dynamic = "force-dynamic";

function ingestCounts(summary: unknown): Record<string, number> {
  if (!summary || typeof summary !== "object") return {};
  const ingest = (summary as Record<string, unknown>).ingest;
  if (!ingest || typeof ingest !== "object") return {};
  return Object.fromEntries(
    Object.entries(ingest as Record<string, unknown>).filter(
      (entry): entry is [string, number] => typeof entry[1] === "number",
    ),
  );
}

export default async function RunDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let run: Awaited<ReturnType<typeof getRun>>;
  try {
    run = await getRun(id);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }
  const counts = ingestCounts(run.summary);

  return (
    <div>
      <Link href="/runs" className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink">
        <ArrowLeft size={14} /> All runs
      </Link>

      <PageHeader
        title={run.externalId}
        description={`${run.tool} · ${run.target.slug} · campaign ${run.campaign.slug}`}
        actions={
          <Badge tone={run.status === "complete" ? "success" : run.status === "partial" ? "warning" : "critical"}>
            {run.status}
          </Badge>
        }
      />

      <div className="mb-4 grid grid-cols-2 gap-3 sm:grid-cols-3 xl:grid-cols-6">
        <StatCard label="Created" value={counts.created ?? 0} />
        <StatCard label="Updated" value={counts.updated ?? 0} />
        <StatCard label="Unchanged" value={counts.unchanged ?? 0} />
        <StatCard label="Not detected" value={counts.notDetected ?? 0} />
        <StatCard label="Reopened" value={counts.reopened ?? 0} />
        <StatCard label="Link suggestions" value={counts.linksSuggested ?? 0} />
      </div>

      <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_340px]">
        <Card className="p-5">
          <SectionTitle>Findings in this run</SectionTitle>
          {run.findings.length ? (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full min-w-[640px] text-left">
                <thead>
                  <tr className="border-b border-line text-[11px] font-semibold uppercase tracking-wider text-faint">
                    <th className="py-2 pr-3">Finding</th>
                    <th className="px-3 py-2">Severity</th>
                    <th className="px-3 py-2">Status</th>
                    <th className="px-3 py-2">Detection</th>
                    <th className="px-3 py-2">Source id</th>
                  </tr>
                </thead>
                <tbody>
                  {run.findings.map((occurrence) => (
                    <tr key={occurrence.id} className="border-b border-line last:border-0">
                      <td className="max-w-[360px] py-2.5 pr-3">
                        <Link href={`/findings/${occurrence.finding.id}`} className="text-sm font-medium hover:text-accent">
                          {occurrence.finding.title}
                        </Link>
                      </td>
                      <td className="px-3 py-2.5">
                        <SeverityBadge severity={occurrence.finding.severity} />
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusBadge status={occurrence.finding.status} />
                      </td>
                      <td className="px-3 py-2.5">
                        <Badge tone={occurrence.detected ? "success" : "neutral"}>
                          {occurrence.detected ? "Detected" : "Not detected"}
                        </Badge>
                      </td>
                      <td className="max-w-[220px] truncate px-3 py-2.5 text-[11px] text-muted">
                        {occurrence.sourceId}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="mt-2 text-xs text-faint">No occurrences recorded (the run may have been empty).</p>
          )}
        </Card>

        <div className="space-y-4">
          <Card className="p-4">
            <SectionTitle>Run metadata</SectionTitle>
            <div className="mt-2 divide-y divide-line">
              <KeyValue label="External id">{run.externalId}</KeyValue>
              <KeyValue label="Tool">{run.tool}</KeyValue>
              <KeyValue label="Tool version">{run.toolVersion ?? "—"}</KeyValue>
              <KeyValue label="Target">{run.target.slug}</KeyValue>
              <KeyValue label="Campaign">{run.campaign.slug}</KeyValue>
              <KeyValue label="Source ref">{run.sourceRef ?? "—"}</KeyValue>
              <KeyValue label="Status">{run.status}</KeyValue>
              <KeyValue label="Started">{formatDate(run.startedAt)}</KeyValue>
              <KeyValue label="Completed">{formatDate(run.completedAt)}</KeyValue>
              <KeyValue label="Created">{formatDate(run.createdAt)}</KeyValue>
            </div>
          </Card>

          <Card className="p-4">
            <SectionTitle>Uploaded artifacts</SectionTitle>
            {run.artifacts.length ? (
              <div className="mt-2 divide-y divide-line">
                {run.artifacts.map((artifact) => (
                  <div key={artifact.id} className="flex items-center justify-between gap-2 py-2">
                    <a
                      href={`/api/v1/runs/${run.id}/artifacts/${artifact.id}`}
                      target="_blank"
                      rel="noreferrer"
                      className="min-w-0 text-sm hover:text-accent"
                    >
                      <span className="block truncate">{artifact.filename}</span>
                      <span className="text-[10px] text-faint">
                        {artifact.kind} · {formatBytes(artifact.size)}
                      </span>
                    </a>
                    <Download size={14} className="shrink-0 text-faint" />
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-xs text-faint">No artifacts attached to this run.</p>
            )}
          </Card>

          <Card className="p-4">
            <SectionTitle>Coverage</SectionTitle>
            {run.coverage?.length ? (
              <div className="mt-2 space-y-1.5">
                {run.coverage.map((subject, index) => (
                  <div key={`${subject.kind}:${subject.key}:${index}`} className="rounded-lg bg-canvas px-2.5 py-1.5 text-[11px]">
                    <div className="font-medium text-ink">{subject.kind}: {subject.key}</div>
                    <div className="text-muted">match {subject.match} · source {subject.source}</div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-xs text-faint">
                No coverage declared or inferred for this run (coverage is unknown for verification purposes).
              </p>
            )}
          </Card>

          <Card className="p-4">
            <SectionTitle>Raw summary</SectionTitle>
            <pre className="mt-2 max-h-[360px] overflow-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
              {JSON.stringify(run.summary ?? {}, null, 2)}
            </pre>
          </Card>
        </div>
      </div>
    </div>
  );
}
