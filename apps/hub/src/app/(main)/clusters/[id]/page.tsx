import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { getCluster } from "@/lib/remediation/clusters";
import { ApiError } from "@/lib/http";
import { Badge, Card, KeyValue, PageHeader, SectionTitle, SeverityBadge } from "@/components/ui";
import { ClusterPlansButton } from "@/components/cluster-plans-button";
import type { Severity } from "@secure-hub/contracts";

export const dynamic = "force-dynamic";

export default async function ClusterDetailPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  let cluster: Awaited<ReturnType<typeof getCluster>>;
  try {
    cluster = await getCluster(id);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }

  return (
    <div>
      <Link href="/findings" className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink">
        <ArrowLeft size={14} /> Back to priority queue
      </Link>

      <PageHeader
        title={cluster.title}
        description={`${cluster.target.slug} · campaign ${cluster.campaign.slug} · root-cause cluster`}
        actions={<ClusterPlansButton clusterId={cluster.id} />}
      />

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
        <Card className="p-5">
          <SectionTitle>Vulnerabilities in this cluster ({cluster.vulnerabilities.length})</SectionTitle>
          {cluster.vulnerabilities.length ? (
            <div className="mt-3 divide-y divide-line">
              {cluster.vulnerabilities.map((vulnerability) => (
                <div key={vulnerability.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                  <Link
                    href={`/vulnerabilities/${vulnerability.id}`}
                    className="text-sm font-medium text-ink hover:text-accent"
                  >
                    {vulnerability.title}
                  </Link>
                  <div className="flex items-center gap-2">
                    {vulnerability.severity ? (
                      <SeverityBadge severity={vulnerability.severity as Severity} />
                    ) : null}
                    {vulnerability.lane ? <Badge tone="neutral">{vulnerability.lane.replaceAll("_", " ")}</Badge> : null}
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-2 text-xs text-faint">No vulnerabilities are assigned to this cluster yet.</p>
          )}
        </Card>

        <div className="space-y-4">
          <Card className="p-4">
            <SectionTitle>Overview</SectionTitle>
            <div className="mt-2 divide-y divide-line">
              <KeyValue label="Weakness">{cluster.weakness_cwe ?? "—"}</KeyValue>
              <KeyValue label="Owner">{cluster.owner ?? "unassigned"}</KeyValue>
              <KeyValue label="Target">{cluster.target.slug}</KeyValue>
              <KeyValue label="Campaign">{cluster.campaign.slug}</KeyValue>
            </div>
          </Card>
          <Card className="p-4">
            <SectionTitle>How clusters work</SectionTitle>
            <p className="mt-2 text-xs leading-5 text-muted">
              Draft plans are created per vulnerability in the cluster when none exist. Verification remains
              per vulnerability and still requires a run that covers each subject.
            </p>
          </Card>
        </div>
      </div>
    </div>
  );
}
