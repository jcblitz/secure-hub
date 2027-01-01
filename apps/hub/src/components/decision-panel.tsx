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

export function DecisionPanel({
  packet,
  findingId,
}: {
  packet: DecisionPacket;
  findingId?: string | null;
}) {
  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <SectionTitle>Decision</SectionTitle>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <Badge tone={LANE_TONE[packet.lane] ?? "neutral"}>{packet.lane.replaceAll("_", " ")}</Badge>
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

      <div className="mt-4">
        <div className="text-[10px] uppercase tracking-wide text-faint">Rationale</div>
        <ul className="mt-1 space-y-1 text-xs text-muted">
          {packet.explanation.map((line, index) => (
            <li key={index}>• {line}</li>
          ))}
        </ul>
      </div>

      <div className="mt-4 overflow-hidden rounded-lg border border-line">
        <table className="w-full text-left text-xs">
          <thead>
            <tr className="border-b border-line bg-[#fafbfc] text-[10px] font-semibold uppercase tracking-wider text-faint">
              <th className="px-3 py-2">Factor</th>
              <th className="px-3 py-2">Bucket</th>
              <th className="px-3 py-2">Source</th>
              <th className="px-3 py-2">As of</th>
              <th className="px-3 py-2">Detail</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(packet.factors).map(([key, factor]) => (
              <tr key={key} className="border-b border-line last:border-0">
                <td className="px-3 py-2 font-medium text-ink">{key}</td>
                <td className="px-3 py-2">
                  <span className={factor.bucket === "unknown" ? "text-faint italic" : "text-ink"}>
                    {factor.bucket}
                  </span>
                </td>
                <td className="px-3 py-2 text-muted">{factor.source}</td>
                <td className="px-3 py-2 text-muted">{factor.as_of ? factor.as_of.slice(0, 10) : "—"}</td>
                <td className="px-3 py-2 text-muted">{factor.detail ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}
