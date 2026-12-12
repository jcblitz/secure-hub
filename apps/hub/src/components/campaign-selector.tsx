"use client";

import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { GitBranch } from "lucide-react";

export function CampaignSelector({
  campaigns,
}: {
  campaigns: Array<{ id: string; slug: string; name: string; isDefault: boolean }>;
}) {
  const router = useRouter();
  const pathname = usePathname();
  const searchParams = useSearchParams();
  const current = searchParams.get("campaign") ?? "main";

  function onChange(value: string) {
    const next = new URLSearchParams(searchParams.toString());
    if (value === "main") next.delete("campaign");
    else next.set("campaign", value);
    next.delete("page");
    const query = next.toString();
    router.push(query ? `${pathname}?${query}` : pathname);
  }

  return (
    <label className="flex items-center gap-2 text-xs text-muted">
      <GitBranch size={14} className="text-faint" />
      <span className="hidden sm:inline">Campaign</span>
      <select
        value={current}
        onChange={(event) => onChange(event.target.value)}
        className="h-8 rounded-lg border border-line-strong bg-surface px-2 text-xs font-medium text-ink focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/15"
      >
        {campaigns.map((campaign) => (
          <option key={campaign.id} value={campaign.slug}>
            {campaign.slug}
          </option>
        ))}
        {!campaigns.some((campaign) => campaign.slug === current) ? (
          <option value={current}>{current}</option>
        ) : null}
      </select>
    </label>
  );
}
