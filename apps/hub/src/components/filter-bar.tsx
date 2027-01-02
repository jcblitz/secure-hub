import Link from "next/link";
import { Search, SlidersHorizontal } from "lucide-react";
import { clsx } from "clsx";
import { buttonClass, inputClass, selectClass } from "@/components/ui";
import { withSearchParams } from "@/lib/url";

const SEVERITIES = [
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
  { value: "info", label: "Info" },
  { value: "unscored", label: "Unscored" },
];

const STATUSES = [
  "open",
  "confirmed",
  "in_progress",
  "fixed",
  "resolved",
  "false_positive",
  "risk_accepted",
  "duplicate",
  "ignored",
];

const VERIFICATIONS = ["not_assessed", "unverified", "verified", "blocked", "failed"];

export function FilterBar({
  params,
  targets,
  labels,
  tools,
  severities,
}: {
  params: URLSearchParams;
  targets: Array<{ slug: string; name: string }>;
  labels: Array<{ name: string }>;
  tools: string[];
  severities: { critical: number; high: number; medium: number; low: number; info: number; unscored: number };
}) {
  const selectedSeverities = params.getAll("severity");
  const activeSeverity = selectedSeverities.length === 1 ? selectedSeverities[0] : null;
  const campaign = params.get("campaign");
  const view = params.get("view");
  const hidden: Array<{ name: string; value: string }> = [];
  if (campaign) hidden.push({ name: "campaign", value: campaign });
  if (view) hidden.push({ name: "view", value: view });

  return (
    <div className="mb-4">
      <div className="mb-3 flex flex-wrap items-center gap-1.5">
        <Link
          href={withSearchParams(params, { severity: null, page: null })}
          className={clsx(
            "rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-colors",
            !selectedSeverities.length
              ? "border-ink bg-ink text-white"
              : "border-line-strong bg-surface text-muted hover:text-ink",
          )}
        >
          All
        </Link>
        {SEVERITIES.map((severity) => {
          const active = activeSeverity === severity.value;
          return (
            <Link
              key={severity.value}
              href={withSearchParams(params, { severity: severity.value, page: null })}
              className={clsx(
                "rounded-full border px-2.5 py-1 text-[11px] font-semibold transition-colors",
                active
                  ? "border-ink bg-ink text-white"
                  : "border-line-strong bg-surface text-muted hover:text-ink",
              )}
            >
              {severity.label}
              <span className={clsx("ml-1.5", active ? "text-white/60" : "text-faint")}>
                {severities[severity.value as keyof typeof severities]}
              </span>
            </Link>
          );
        })}
      </div>

      <form
        method="get"
        action="/findings"
        className="rounded-xl border border-line bg-surface p-3 shadow-[0_1px_2px_rgba(16,24,40,0.03)]"
      >
        {hidden.map((entry) => (
          <input key={entry.name} type="hidden" name={entry.name} value={entry.value} />
        ))}
        <div className="space-y-2">
          <div className="relative min-w-0">
            <Search size={15} className="pointer-events-none absolute left-2.5 top-2.5 text-faint" />
            <input
              name="q"
              aria-label="Search findings"
              defaultValue={params.get("q") ?? ""}
              placeholder="Search findings, descriptions, categories, targets…"
              className={`${inputClass} pl-8`}
            />
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <select name="status" aria-label="Filter by status" defaultValue={params.get("status") ?? ""} className={selectClass}>
              <option value="">All statuses</option>
              {STATUSES.map((status) => (
                <option key={status} value={status}>
                  {status.replaceAll("_", " ")}
                </option>
              ))}
            </select>
            <select
              name="verification"
              aria-label="Filter by verification"
              defaultValue={params.get("verification") ?? ""}
              className={selectClass}
            >
              <option value="">All verification</option>
              {VERIFICATIONS.map((status) => (
                <option key={status} value={status}>
                  {status.replaceAll("_", " ")}
                </option>
              ))}
            </select>
            <select name="tool" aria-label="Filter by tool" defaultValue={params.get("tool") ?? ""} className={selectClass}>
              <option value="">All tools</option>
              {tools.map((tool) => (
                <option key={tool} value={tool}>
                  {tool}
                </option>
              ))}
            </select>
            <select name="target" aria-label="Filter by target" defaultValue={params.get("target") ?? ""} className={selectClass}>
              <option value="">All targets</option>
              {targets.map((target) => (
                <option key={target.slug} value={target.slug}>
                  {target.slug}
                </option>
              ))}
            </select>
            <select name="label" aria-label="Filter by label" defaultValue={params.get("label") ?? ""} className={selectClass}>
              <option value="">All labels</option>
              {labels.map((label) => (
                <option key={label.name} value={label.name}>
                  {label.name}
                </option>
              ))}
            </select>
            <select name="detection" aria-label="Filter by detection state" defaultValue={params.get("detection") ?? ""} className={selectClass}>
              <option value="">Any detection</option>
              <option value="detected">Detected</option>
              <option value="not_detected">Not detected</option>
            </select>
            <select name="sort" aria-label="Sort findings" defaultValue={params.get("sort") ?? "severity"} className={selectClass}>
              <option value="severity">Sort: severity</option>
              <option value="last_seen">Sort: last seen</option>
              <option value="first_seen">Sort: first seen</option>
              <option value="title">Sort: title</option>
            </select>
            <button type="submit" className={buttonClass("primary", "sm")}>
              <SlidersHorizontal size={13} /> Apply
            </button>
            <Link
              href={`/findings${withSearchParams(params, {
                q: null,
                status: null,
                verification: null,
                tool: null,
                target: null,
                label: null,
                detection: null,
                sort: null,
                severity: null,
                page: null,
              })}`}
              className={buttonClass("ghost", "sm")}
            >
              Clear filters
            </Link>
          </div>
        </div>
      </form>
    </div>
  );
}
