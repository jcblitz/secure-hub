import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import type { Severity } from "@secure-hub/contracts";
import { getVulnerabilityDetail } from "@/lib/decisions/service";
import { DecisionPanel } from "@/components/decision-panel";
import { VulnerabilityActions } from "@/components/vulnerability-actions";
import { ContextForm } from "@/components/context-form";
import { RemediationPlanCard } from "@/components/remediation-plan-card";
import { ClusterPanel } from "@/components/cluster-panel";
import { Badge, Card, KeyValue, SectionTitle, SeverityBadge, StatusBadge, VerificationBadge } from "@/components/ui";
import { formatRelative, locationText } from "@/lib/format";

export const dynamic = "force-dynamic";

const LANE_TONE: Record<string, "critical" | "high" | "medium" | "low" | "accent" | "neutral"> = {
  act_now: "critical",
  fix_now: "high",
  verify: "accent",
  validate: "medium",
  plan: "neutral",
  monitor: "low",
  accept: "neutral",
};

export default async function VulnerabilityDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  const search = await searchParams;
  const campaign = typeof search.campaign === "string" ? search.campaign : null;
  const detail = await getVulnerabilityDetail(id);
  if (!detail) notFound();
  const baseQuery = campaign ? `?campaign=${encodeURIComponent(campaign)}` : "";

  return (
    <div>
      <Link href={`/findings${baseQuery}`} className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink">
        <ArrowLeft size={14} /> Back to priority queue
      </Link>

      <div className="mb-4">
        <div className="flex flex-wrap items-center gap-2">
          {detail.packet ? (
            <SeverityBadge severity={detail.packet.factors.severity.bucket as Severity} />
          ) : null}
          {detail.packet ? (
            <Badge tone={LANE_TONE[detail.packet.lane] ?? "neutral"}>
              {detail.packet.lane.replaceAll("_", " ")}
            </Badge>
          ) : null}
          <Badge tone="neutral">{detail.campaign.slug}</Badge>
          {detail.mergedIntoId ? <Badge tone="warning">Merged</Badge> : null}
        </div>
        <h1 className="mt-2 max-w-4xl text-2xl font-semibold leading-tight tracking-tight text-ink">
          {detail.title}
        </h1>
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          <Link href={`/targets/${encodeURIComponent(detail.target.slug)}${baseQuery}`} className="font-medium text-ink hover:text-accent">
            {detail.target.slug}
          </Link>
          <span>owner: {detail.target.owner ?? detail.packet?.owner ?? "unassigned"}</span>
          <span>criticality: {detail.target.criticality}</span>
          <span>environment: {detail.target.environment}</span>
          <span>updated {formatRelative(detail.updatedAt)}</span>
        </div>
      </div>

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-4">
          {detail.packet ? <DecisionPanel packet={detail.packet} findingId={detail.members[0]?.id ?? null} /> : null}

          <Card className="p-5">
            <SectionTitle>Exposure and reachability context</SectionTitle>
            <p className="mt-1 text-xs text-muted">
              {detail.context
                ? `Last updated by ${detail.context.updated_by ?? "unknown"} (${detail.context.method}, source ${detail.context.source}, confidence ${detail.context.confidence}).`
                : "No context recorded; exposure and reachability are unknown and not treated as low."}
            </p>
            <div className="mt-3">
              <ContextForm vulnerabilityId={detail.id} initial={detail.context} />
            </div>
          </Card>

          <Card className="p-5">
            <SectionTitle>Remediation plans</SectionTitle>
            <div className="mt-3">
              <RemediationPlanCard vulnerabilityId={detail.id} plans={detail.remediation_plans} />
            </div>
          </Card>

          <Card className="p-5">
            <SectionTitle>Member findings ({detail.members.length})</SectionTitle>
            <div className="mt-3 overflow-x-auto">
              <table className="w-full min-w-[760px] text-left text-xs">
                <thead>
                  <tr className="border-b border-line text-[10px] uppercase tracking-wider text-faint">
                    <th className="px-2 py-2">Tool</th>
                    <th className="px-2 py-2">Title</th>
                    <th className="px-2 py-2">Severity</th>
                    <th className="px-2 py-2">Status</th>
                    <th className="px-2 py-2">Verification</th>
                    <th className="px-2 py-2">Location</th>
                    <th className="px-2 py-2">Finding</th>
                  </tr>
                </thead>
                <tbody>
                  {detail.members.map((member) => (
                    <tr key={member.id} className="border-b border-line last:border-0">
                      <td className="px-2 py-2 text-muted">{member.tool}</td>
                      <td className="max-w-[260px] px-2 py-2">
                        <Link href={`/findings/${member.id}${baseQuery}`} className="font-medium text-ink hover:text-accent">
                          {member.title}
                        </Link>
                      </td>
                      <td className="px-2 py-2"><SeverityBadge severity={member.severity} /></td>
                      <td className="px-2 py-2"><StatusBadge status={member.status} /></td>
                      <td className="px-2 py-2"><VerificationBadge status={member.verificationStatus} /></td>
                      <td className="px-2 py-2 text-muted">{locationText(member.location) || "—"}</td>
                      <td className="px-2 py-2">
                        <Link href={`/findings/${member.id}${baseQuery}`} className="text-accent hover:underline">
                          {member.id.slice(0, 8)}
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </div>

        <div className="space-y-4">
          <Card className="p-4">
            <SectionTitle>Root-cause cluster</SectionTitle>
            <div className="mt-3">
              <ClusterPanel
                vulnerabilityId={detail.id}
                targetSlug={detail.target.slug}
                campaignSlug={detail.campaign.slug}
                clusters={detail.clusters}
              />
            </div>
          </Card>

          <Card className="p-4">
            <SectionTitle>Merge / split</SectionTitle>
            <div className="mt-3">
              <VulnerabilityActions
                vulnerabilityId={detail.id}
                members={detail.members.map((member) => ({ id: member.id, title: member.title }))}
              />
            </div>
          </Card>

          <Card className="p-4">
            <SectionTitle>Overview</SectionTitle>
            <div className="mt-2 divide-y divide-line">
              <KeyValue label="Vulnerability ID">{detail.id}</KeyValue>
              <KeyValue label="CWE">{detail.cwe?.length ? detail.cwe.join(", ") : "—"}</KeyValue>
              <KeyValue label="Subject">{detail.subjectKey ?? "—"}</KeyValue>
              <KeyValue label="Members">{detail.members.length}</KeyValue>
              {detail.merged_from?.length ? (
                <KeyValue label="Merged from">
                  {detail.merged_from.map((entry) => entry.title).join(", ")}
                </KeyValue>
              ) : null}
            </div>
          </Card>
        </div>
      </div>
    </div>
  );
}
