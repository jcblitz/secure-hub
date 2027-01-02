import Link from "next/link";
import type { DecisionPacket } from "@secure-hub/contracts";
import { Badge, Card, SectionTitle } from "@/components/ui";

const LANE_TONE: Record<string, "critical" | "high" | "medium" | "low" | "accent" | "neutral"> = {
  act_now: "critical",
  fix_now: "high",
  verify: "accent",
  validate: "medium",
  plan: "neutral",
  monitor: "low",
  accept: "neutral",
};

const FACTOR_ORDER: Array<{ key: keyof DecisionPacket["factors"]; label: string }> = [
  { key: "severity", label: "Severity" },
  { key: "exploitability.kev", label: "Known exploited (KEV)" },
  { key: "exploitability.epss", label: "EPSS exploit likelihood" },
  { key: "exposure", label: "Exposure" },
  { key: "reachability", label: "Reachability" },
  { key: "criticality", label: "Target criticality" },
  { key: "environment", label: "Environment" },
  { key: "confidence", label: "Finding confidence" },
  { key: "fix", label: "Fix availability" },
  { key: "time_sensitivity", label: "Time sensitivity" },
  { key: "lifecycle", label: "Lifecycle" },
  { key: "detector_trust", label: "Detector trust" },
];

const SUMMARY_KEYS: Array<keyof DecisionPacket["factors"]> = [
  "severity",
  "exploitability.kev",
  "exploitability.epss",
  "exposure",
  "reachability",
  "confidence",
];

function humanize(value: string): string {
  return value.replaceAll("_", " ");
}

export function DecisionPanel({
  packet,
  findingId,
}: {
  packet: DecisionPacket;
  findingId?: string | null;
}) {
  const summary = SUMMARY_KEYS.map((key) => ({
    key,
    label: FACTOR_ORDER.find((entry) => entry.key === key)?.label ?? key,
    factor: packet.factors[key],
  }));

  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <SectionTitle>Decision</SectionTitle>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <Badge tone={LANE_TONE[packet.lane] ?? "neutral"}>{humanize(packet.lane)}</Badge>
            <span className="text-xs text-muted">
              score {packet.rank_score} · rule {packet.matched_rule} · policy {packet.policy_id} v{packet.policy_version}
            </span>
          </div>
        </div>
        {findingId ? (
          <Link href={`/findings/${findingId}`} className="text-xs font-medium text-accent hover:underline">
            Open primary finding
          </Link>
        ) : null}
      </div>

      <div className="mt-3 grid gap-2 text-xs sm:grid-cols-3">
        <div className="rounded-lg bg-canvas px-3 py-2">
          <div className="text-[10px] uppercase tracking-wide text-faint">Owner</div>
          <div className="mt-0.5 font-medium text-ink">{packet.owner ?? "Unassigned"}</div>
        </div>
        <div className="rounded-lg bg-canvas px-3 py-2">
          <div className="text-[10px] uppercase tracking-wide text-faint">Due</div>
          <div className="mt-0.5 font-medium text-ink">
            {packet.due_at ? packet.due_at.slice(0, 10) : "No SLA"}
          </div>
        </div>
        <div className="rounded-lg bg-canvas px-3 py-2">
          <div className="text-[10px] uppercase tracking-wide text-faint">Confidence</div>
          <div className="mt-0.5 font-medium text-ink">{packet.confidence}</div>
        </div>
      </div>

      <div className="mt-3 rounded-lg border border-line bg-surface px-3 py-2">
        <div className="text-[10px] uppercase tracking-wide text-faint">Recommended action</div>
        <div className="mt-0.5 text-sm font-medium text-ink">{packet.recommended_action.summary}</div>
      </div>

      <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3">
        {summary.map(({ key, label, factor }) => (
          <div key={key} className="rounded-lg border border-line px-3 py-2">
            <div className="text-[10px] uppercase tracking-wide text-faint">{label}</div>
            <div className={factor.bucket === "unknown" ? "mt-0.5 text-xs italic text-faint" : "mt-0.5 text-xs font-medium text-ink"}>
              {humanize(factor.bucket)}
            </div>
          </div>
        ))}
      </div>

      <div className="mt-4">
        <div className="text-[10px] uppercase tracking-wide text-faint">Rationale</div>
        <ul className="mt-1 space-y-1 text-xs leading-5 text-muted">
          {packet.explanation.map((line, index) => (
            <li key={index}>• {line}</li>
          ))}
        </ul>
      </div>

      <details className="mt-4 rounded-lg border border-line">
        <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-ink focus:outline-none focus-visible:ring-2 focus-visible:ring-accent">
          All {FACTOR_ORDER.length} factors — source, as-of date, and confidence
        </summary>
        <div className="overflow-x-auto border-t border-line">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-line bg-[#fafbfc] text-[10px] font-semibold uppercase tracking-wider text-faint">
                <th className="px-3 py-2">Factor</th>
                <th className="px-3 py-2">Value</th>
                <th className="px-3 py-2">Source</th>
                <th className="px-3 py-2">As of</th>
                <th className="px-3 py-2">Confidence</th>
                <th className="px-3 py-2">Detail</th>
              </tr>
            </thead>
            <tbody>
              {FACTOR_ORDER.map(({ key, label }) => {
                const factor = packet.factors[key];
                return (
                  <tr key={key} className="border-b border-line last:border-0">
                    <td className="px-3 py-2 font-medium text-ink">{label}</td>
                    <td className="px-3 py-2">
                      <span className={factor.bucket === "unknown" ? "italic text-faint" : "text-ink"}>
                        {humanize(factor.bucket)}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-muted">{factor.source}</td>
                    <td className="px-3 py-2 text-muted">{factor.as_of ? factor.as_of.slice(0, 10) : "—"}</td>
                    <td className="px-3 py-2 text-muted">{factor.confidence}</td>
                    <td className="px-3 py-2 text-muted">{factor.detail ?? "—"}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </details>
    </Card>
  );
}
