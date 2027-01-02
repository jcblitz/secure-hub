import Link from "next/link";
import { ArrowUpRight, Link2 } from "lucide-react";
import type { PriorityLane, Severity } from "@secure-hub/contracts";
import { Badge, SeverityBadge } from "@/components/ui";
import { formatRelative, truncate } from "@/lib/format";

interface QueueRow {
  id: string;
  title: string;
  severity: string;
  target: { slug: string; name: string };
  campaign: { slug: string };
  memberCount: number;
  packet: {
    lane: PriorityLane;
    rank_score: number;
    factors: {
      severity: { bucket: string };
      "exploitability.kev": { bucket: string; as_of?: string; detail?: string };
      "exploitability.epss": { bucket: string; detail?: string };
      confidence: { bucket: string };
      criticality: { bucket: string };
      environment: { bucket: string };
    };
    owner: string | null;
    due_at: string | null;
    recommended_action: { summary: string };
  };
}

const LANE_TONE: Record<string, "critical" | "high" | "medium" | "low" | "accent" | "neutral"> = {
  act_now: "critical",
  fix_now: "high",
  verify: "accent",
  validate: "medium",
  plan: "neutral",
  monitor: "low",
  accept: "neutral",
};

export function PriorityQueueTable({
  items,
  params,
}: {
  items: QueueRow[];
  params: URLSearchParams;
}) {
  const campaign = params.get("campaign");
  const baseQuery = campaign ? `?campaign=${encodeURIComponent(campaign)}` : "";
  return (
    <div className="overflow-hidden rounded-xl border border-line bg-surface">
      <div className="divide-y divide-line md:hidden">
        {items.map((item) => {
          const packet = item.packet;
          return (
            <Link
              key={item.id}
              href={`/vulnerabilities/${item.id}${baseQuery}`}
              className="block p-4 hover:bg-[#fcfcfd] focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-accent"
            >
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge tone={LANE_TONE[packet.lane] ?? "neutral"}>{packet.lane.replaceAll("_", " ")}</Badge>
                <SeverityBadge severity={item.severity as Severity} />
                {packet.factors["exploitability.kev"].bucket === "yes" ? <Badge tone="critical">KEV</Badge> : null}
              </div>
              <div className="mt-2 text-sm font-medium text-ink">{item.title}</div>
              <div className="mt-1 text-[11px] text-muted">
                {item.target.slug} · {packet.owner ? `owner ${packet.owner}` : "unassigned"}
              </div>
              <div className="mt-0.5 text-[10px] text-faint">
                {packet.factors.criticality.bucket} criticality · {packet.factors.environment.bucket} environment
                {packet.due_at ? ` · due ${packet.due_at.slice(0, 10)}` : ""}
              </div>
              <div className="mt-2 text-xs text-muted">
                <span className="font-medium text-ink">Next:</span> {packet.recommended_action.summary}
              </div>
              {item.memberCount > 1 ? (
                <div className="mt-1.5 inline-flex items-center gap-1 rounded bg-accent-soft px-1.5 py-0.5 text-[10px] text-accent-ink">
                  <Link2 size={10} /> {item.memberCount} findings
                </div>
              ) : null}
            </Link>
          );
        })}
      </div>
      <div className="hidden overflow-x-auto md:block">
        <table className="w-full min-w-[1120px] border-collapse text-left">
          <thead>
            <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
              <th className="px-4 py-2.5">Lane</th>
              <th className="px-4 py-2.5">Severity</th>
              <th className="px-4 py-2.5">Vulnerability</th>
              <th className="px-4 py-2.5">Target / owner</th>
              <th className="px-4 py-2.5">Signals</th>
              <th className="px-4 py-2.5">Due</th>
              <th className="px-4 py-2.5">Recommended action</th>
              <th className="w-8 px-2 py-2.5" />
            </tr>
          </thead>
          <tbody>
            {items.map((item) => {
              const packet = item.packet;
              return (
                <tr key={item.id} className="group border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                  <td className="px-4 py-3 align-top">
                    <Badge tone={LANE_TONE[packet.lane] ?? "neutral"}>{packet.lane.replaceAll("_", " ")}</Badge>
                    <div className="mt-1 text-[10px] text-faint">score {packet.rank_score}</div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <SeverityBadge severity={item.severity as Severity} />
                  </td>
                  <td className="max-w-[360px] px-4 py-3 align-top">
                    <Link
                      href={`/vulnerabilities/${item.id}${baseQuery}`}
                      className="line-clamp-2 text-sm font-medium text-ink hover:text-accent"
                    >
                      {item.title}
                    </Link>
                    <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-muted">
                      <span className="rounded bg-canvas px-1.5 py-0.5">{item.campaign.slug}</span>
                      {item.memberCount > 1 ? (
                        <span className="inline-flex items-center gap-1 rounded bg-accent-soft px-1.5 py-0.5 text-accent-ink">
                          <Link2 size={10} /> {item.memberCount} findings
                        </span>
                      ) : null}
                      <span>{packet.factors.confidence.bucket} confidence</span>
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <Link
                      href={`/targets/${encodeURIComponent(item.target.slug)}${baseQuery}`}
                      className="text-sm text-ink hover:text-accent"
                    >
                      {item.target.slug}
                    </Link>
                    <div className="mt-0.5 text-[11px] text-muted">
                      {packet.owner ? `owner: ${packet.owner}` : "unassigned"}
                    </div>
                    <div className="mt-0.5 text-[10px] text-faint">
                      {packet.factors.criticality.bucket} criticality · {packet.factors.environment.bucket} environment
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <div className="flex flex-wrap gap-1">
                      {packet.factors["exploitability.kev"].bucket === "yes" ? (
                        <Badge tone="critical">KEV</Badge>
                      ) : null}
                      {packet.factors["exploitability.epss"].bucket === "high" ? (
                        <Badge tone="high">EPSS high</Badge>
                      ) : packet.factors["exploitability.epss"].bucket === "medium" ? (
                        <Badge tone="medium">EPSS med</Badge>
                      ) : null}
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top text-xs text-muted">
                    {packet.due_at ? (
                      <span title={packet.due_at}>{formatRelative(new Date(packet.due_at))}</span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="max-w-[260px] px-4 py-3 align-top text-xs text-muted">
                    {truncate(packet.recommended_action.summary, 140)}
                  </td>
                  <td className="px-2 py-3 align-top">
                    <Link
                      href={`/vulnerabilities/${item.id}${baseQuery}`}
                      className="text-faint opacity-0 transition-opacity group-hover:opacity-100"
                      aria-label={`Open ${item.title}`}
                    >
                      <ArrowUpRight size={15} />
                    </Link>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
