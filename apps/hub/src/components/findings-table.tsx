import Link from "next/link";
import { ArrowUpRight, Link2 } from "lucide-react";
import { clsx } from "clsx";
import type { Severity } from "@secure-hub/contracts";
import { DetectionBadge, SeverityBadge, StatusBadge, VerificationBadge } from "@/components/ui";
import { assetValues, formatRelative, locationText, truncate } from "@/lib/format";

interface FindingRow {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  status: Parameters<typeof StatusBadge>[0]["status"];
  verificationStatus: Parameters<typeof VerificationBadge>[0]["status"];
  detectionState: "detected" | "not_detected";
  tool: string;
  category: string | null;
  lastSeenAt: Date | null;
  assets: unknown;
  location: unknown;
  target: { slug: string; name: string };
  campaign: { slug: string };
  linkCount?: number;
}

export function FindingsTable({
  items,
  params,
}: {
  items: FindingRow[];
  params: URLSearchParams;
}) {
  const campaign = params.get("campaign");
  const baseQuery = campaign ? `?campaign=${encodeURIComponent(campaign)}` : "";

  return (
    <div className="overflow-hidden rounded-xl border border-line bg-surface">
      <div className="overflow-x-auto">
        <table className="w-full min-w-[980px] border-collapse text-left">
          <thead>
            <tr className="border-b border-line bg-[#fafbfc] text-[11px] font-semibold uppercase tracking-wider text-faint">
              <th className="px-4 py-2.5">Severity</th>
              <th className="px-4 py-2.5">Vulnerability</th>
              <th className="px-4 py-2.5">Target</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Verification</th>
              <th className="px-4 py-2.5">Campaign</th>
              <th className="px-4 py-2.5">Tool</th>
              <th className="px-4 py-2.5 text-right">Last seen</th>
              <th className="w-8 px-2 py-2.5" />
            </tr>
          </thead>
          <tbody>
            {items.map((item) => {
              const location = locationText(item.location);
              const assets = assetValues(item.assets);
              return (
                <tr key={item.id} className="group border-b border-line last:border-0 hover:bg-[#fcfcfd]">
                  <td className="px-4 py-3 align-top">
                    <SeverityBadge severity={item.severity} />
                  </td>
                  <td className="max-w-[420px] px-4 py-3 align-top">
                    <Link
                      href={`/findings/${item.id}${baseQuery}`}
                      className="line-clamp-2 text-sm font-medium text-ink hover:text-accent"
                    >
                      {item.title}
                    </Link>
                    <p className="mt-0.5 line-clamp-1 text-xs text-muted">
                      {truncate(item.description, 160) || location || "No description"}
                    </p>
                    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                      {item.category ? (
                        <span className="rounded bg-info-soft px-1.5 py-0.5 text-[10px] font-medium text-info">
                          {item.category}
                        </span>
                      ) : null}
                      {item.linkCount ? (
                        <span className="inline-flex items-center gap-1 rounded bg-accent-soft px-1.5 py-0.5 text-[10px] font-medium text-accent-ink">
                          <Link2 size={10} /> {item.linkCount} linked
                        </span>
                      ) : null}
                      <DetectionBadge state={item.detectionState} />
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <Link
                      href={`/targets/${encodeURIComponent(item.target.slug)}${baseQuery}`}
                      className="text-sm text-ink hover:text-accent"
                    >
                      {item.target.slug}
                    </Link>
                    <div className="mt-0.5 max-w-[220px] truncate text-[11px] text-muted">
                      {assets[0] ?? location ?? item.target.name}
                    </div>
                  </td>
                  <td className="px-4 py-3 align-top">
                    <StatusBadge status={item.status} />
                  </td>
                  <td className="px-4 py-3 align-top">
                    <VerificationBadge status={item.verificationStatus} />
                  </td>
                  <td className="px-4 py-3 align-top">
                    <span className="rounded-md bg-canvas px-1.5 py-0.5 text-[11px] font-medium text-muted">
                      {item.campaign.slug}
                    </span>
                  </td>
                  <td className="px-4 py-3 align-top text-xs text-muted">{item.tool}</td>
                  <td
                    className={clsx("px-4 py-3 text-right align-top text-xs", "text-muted")}
                    title={item.lastSeenAt ? new Date(item.lastSeenAt).toISOString() : undefined}
                  >
                    {formatRelative(item.lastSeenAt)}
                  </td>
                  <td className="px-2 py-3 align-top">
                    <Link
                      href={`/findings/${item.id}${baseQuery}`}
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
