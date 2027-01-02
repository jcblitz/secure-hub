import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft, ArrowUpRight, ExternalLink, GitBranch, Link2, ShieldCheck } from "lucide-react";
import { getFinding } from "@/lib/findings/service";
import { getRuntimeSettings } from "@/lib/catalog/service";
import { ApiError } from "@/lib/http";
import { FindingActions } from "@/components/finding-actions";
import { LinkActions } from "@/components/link-actions";
import { ContextForm } from "@/components/context-form";
import { Markdown } from "@/components/markdown";
import {
  ConditionsSection,
  EvidenceSection,
  ExecutionSection,
  RemediationSection,
  SeveritySection,
} from "@/components/evidence";
import {
  Badge,
  Card,
  DetectionBadge,
  KeyValue,
  SectionTitle,
  SeverityBadge,
  StatusBadge,
  VerificationBadge,
} from "@/components/ui";
import { assetValues, formatDate, formatRelative, humanize, locationText } from "@/lib/format";
import { searchParamsFromRecord } from "@/lib/url";

export const dynamic = "force-dynamic";

const EVENT_LABEL: Record<string, string> = {
  created: "Finding created",
  status_changed: "Status changed",
  verification_changed: "Verification changed",
  not_detected: "Not detected in a run",
  re_detected: "Detected again",
  regressed: "Regression reopened",
  note: "Note added",
  link: "Duplicate link updated",
};

export default async function FindingDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}) {
  const { id } = await params;
  const search = searchParamsFromRecord(await searchParams);
  const campaign = search.get("campaign");
  const backHref = `/findings${campaign ? `?campaign=${encodeURIComponent(campaign)}` : ""}`;

  let finding: Awaited<ReturnType<typeof getFinding>>;
  try {
    finding = await getFinding(id);
  } catch (error) {
    if (error instanceof ApiError && error.status === 404) notFound();
    throw error;
  }
  const settings = await getRuntimeSettings();

  const sourceMeta = (finding.sourceMetadata ?? {}) as Record<string, unknown>;
  const artexId = typeof sourceMeta.artex_finding_id === "string" ? sourceMeta.artex_finding_id : null;
  const artexUrl =
    artexId && settings.artexBaseUrl
      ? `${settings.artexBaseUrl.replace(/\/$/, "")}/function/findings/detail?id=${encodeURIComponent(artexId)}`
      : null;

  const assets = assetValues(finding.assets);
  const location = locationText(finding.location);
  const links = finding.links.filter((link) => link.state !== "dismissed");
  const dismissedLinks = finding.links.filter((link) => link.state === "dismissed");

  return (
    <div>
      <Link href={backHref} className="mb-4 inline-flex items-center gap-1.5 text-xs font-medium text-muted hover:text-ink">
        <ArrowLeft size={14} /> Back to findings
      </Link>

      <div className="mb-4">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={finding.severity} />
          <StatusBadge status={finding.status} />
          <VerificationBadge status={finding.verificationStatus} />
          <DetectionBadge state={finding.detectionState} />
          {finding.category ? <Badge tone="neutral">{finding.category}</Badge> : null}
        </div>
        <h1 className="mt-2 max-w-4xl text-2xl font-semibold leading-tight tracking-tight text-ink">
          {finding.title}
        </h1>
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted">
          <Link href={`/targets/${encodeURIComponent(finding.target.slug)}${campaign ? `?campaign=${encodeURIComponent(campaign)}` : ""}`} className="font-medium text-ink hover:text-accent">
            {finding.target.slug}
          </Link>
          <span className="inline-flex items-center gap-1">
            <GitBranch size={12} /> {finding.campaign.slug}
          </span>
          <span>{finding.tool}</span>
          {finding.sourceVerdict ? <span>source verdict: {finding.sourceVerdict}</span> : null}
          <span>last seen {formatRelative(finding.lastSeenAt)}</span>
        </div>
      </div>

      {finding.detectionState === "not_detected" ? (
        <div className="mb-4 flex flex-wrap items-center gap-2 rounded-xl border border-medium/20 bg-medium-soft/50 px-4 py-3 text-xs text-medium">
          <ShieldCheck size={15} />
          <span className="font-semibold">Not detected in the latest complete run.</span>
          <span>The status is unchanged until a human or agent records a verification.</span>
          {finding.notDetectedSince ? <span>(since {formatDate(finding.notDetectedSince)})</span> : null}
        </div>
      ) : null}

      {finding.decision && finding.vulnerability ? (
        <Card className="mb-4 p-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Badge tone="accent">{finding.decision.lane.replaceAll("_", " ")}</Badge>
              <span className="text-xs text-muted">
                Decision score {finding.decision.rank_score} · policy {finding.decision.policy_id} v
                {finding.decision.policy_version} · {finding.decision.recommended_action.summary}
              </span>
            </div>
            <Link
              href={`/vulnerabilities/${finding.vulnerability.id}${campaign ? `?campaign=${encodeURIComponent(campaign)}` : ""}`}
              className="text-xs font-medium text-accent hover:underline"
            >
              Open vulnerability decision →
            </Link>
          </div>
        </Card>
      ) : null}

      <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
        <div className="space-y-4">
          <Card className="p-5">
            <SectionTitle>Description</SectionTitle>
            <div className="mt-3">
              {finding.description ? (
                <Markdown>{finding.description}</Markdown>
              ) : (
                <p className="text-sm text-faint">No description recorded.</p>
              )}
            </div>
          </Card>

          {finding.rootCause || finding.intendedBehavior ? (
            <Card className="p-5">
              <SectionTitle>Root cause & intended behavior</SectionTitle>
              <div className="mt-3 space-y-3">
                {finding.rootCause ? (
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-faint">Root cause</h3>
                    <div className="mt-1">
                      <Markdown>{finding.rootCause}</Markdown>
                    </div>
                  </div>
                ) : null}
                {finding.intendedBehavior ? (
                  <div>
                    <h3 className="text-xs font-semibold uppercase tracking-wide text-faint">Intended behavior</h3>
                    <div className="mt-1">
                      <Markdown>{finding.intendedBehavior}</Markdown>
                    </div>
                  </div>
                ) : null}
              </div>
            </Card>
          ) : null}

          {finding.impact ? (
            <Card className="p-5">
              <SectionTitle>Impact</SectionTitle>
              <div className="mt-3">
                <Markdown>{finding.impact}</Markdown>
              </div>
            </Card>
          ) : null}

          <EvidenceSection evidence={finding.evidence} />
          <ExecutionSection execution={finding.execution} />
          <RemediationSection remediation={finding.remediation} />
          <ConditionsSection conditions={finding.conditions} />
          <SeveritySection severityDetail={finding.severityDetail} confidence={finding.confidence} />

          {finding.sourceMetadata && Object.keys(finding.sourceMetadata).length ? (
            <Card className="p-5">
              <SectionTitle>Source metadata</SectionTitle>
              <details className="mt-3">
                <summary className="cursor-pointer text-xs text-muted">Show raw metadata</summary>
                <pre className="mt-2 max-h-[420px] overflow-auto rounded-lg bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200">
                  {JSON.stringify(finding.sourceMetadata, null, 2)}
                </pre>
              </details>
            </Card>
          ) : null}
        </div>

        <div className="space-y-4">
          {finding.vulnerability ? (
            <Card className="p-4">
              <div className="flex items-start justify-between gap-2">
                <SectionTitle>Exposure and reachability context</SectionTitle>
                <Link
                  href={`/vulnerabilities/${finding.vulnerability.id}${campaign ? `?campaign=${encodeURIComponent(campaign)}` : ""}`}
                  className="shrink-0 text-[11px] font-medium text-accent hover:underline"
                >
                  Decision & group
                </Link>
              </div>
              <p className="mt-1 text-xs text-muted">
                Shared across the vulnerability group. Context recorded here changes the decision lane for every
                member finding.
              </p>
              <div className="mt-3">
                <ContextForm vulnerabilityId={finding.vulnerability.id} initial={finding.context} />
              </div>
            </Card>
          ) : null}

          <FindingActions
            findingId={finding.id}
            status={finding.status}
            verificationStatus={finding.verificationStatus}
          />

          <Card className="p-4">
            <SectionTitle>Details</SectionTitle>
            <div className="mt-2 divide-y divide-line">
              <KeyValue label="Target">
                <Link href={`/targets/${encodeURIComponent(finding.target.slug)}`} className="hover:text-accent">
                  {finding.target.slug}
                </Link>
              </KeyValue>
              <KeyValue label="Campaign">{finding.campaign.slug}</KeyValue>
              <KeyValue label="Tool">{finding.tool}</KeyValue>
              <KeyValue label="Detection">{finding.detectionState === "detected" ? "Detected" : "Not detected"}</KeyValue>
              <KeyValue label="Location">
                <span className="break-all">{location || "—"}</span>
              </KeyValue>
              {assets.length ? (
                <KeyValue label="Assets">
                  <span className="break-all">{assets.join(", ")}</span>
                </KeyValue>
              ) : null}
              <KeyValue label="CWE">{finding.cwe?.length ? finding.cwe.join(", ") : "—"}</KeyValue>
              <KeyValue label="Confidence">{finding.confidence ?? "—"}</KeyValue>
              <KeyValue label="First seen">{formatDate(finding.createdAt)}</KeyValue>
              <KeyValue label="Last seen">{formatDate(finding.lastSeenAt)}</KeyValue>
              <KeyValue label="Source fingerprint">
                <code className="break-all text-[11px]">{finding.sourceFingerprint ?? finding.identityHash}</code>
              </KeyValue>
              {artexUrl ? (
                <KeyValue label="ARTEX">
                  <a href={artexUrl} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-accent hover:underline">
                    Open finding <ExternalLink size={12} />
                  </a>
                </KeyValue>
              ) : null}
            </div>
          </Card>

          <Card className="p-4">
            <div className="flex items-center justify-between">
              <SectionTitle>Possible duplicates</SectionTitle>
              <Link2 size={14} className="text-faint" />
            </div>
            {links.length ? (
              <div className="mt-3 space-y-3">
                {links.map((link) => (
                  <div key={link.id} className="rounded-lg border border-line bg-canvas/50 p-3">
                    <div className="flex items-start justify-between gap-2">
                      <Link
                        href={`/findings/${link.other?.id ?? link.findingBId}${campaign ? `?campaign=${encodeURIComponent(campaign)}` : ""}`}
                        className="text-sm font-medium leading-snug hover:text-accent"
                      >
                        {link.other?.title ?? "Linked finding"}
                      </Link>
                      <span className="shrink-0 rounded bg-white px-1.5 py-0.5 text-[10px] font-medium ring-1 ring-line">
                        {Math.round(link.score * 100)}%
                      </span>
                    </div>
                    {link.other ? (
                      <div className="mt-1 flex flex-wrap items-center gap-1.5">
                        <SeverityBadge severity={link.other.severity} />
                        <StatusBadge status={link.other.status} />
                        <VerificationBadge status={link.other.verificationStatus} />
                        <span className="text-[10px] text-muted">{link.other.tool}</span>
                      </div>
                    ) : null}
                    {link.reasons?.length ? (
                      <p className="mt-1.5 text-[11px] leading-5 text-muted">{link.reasons.join(" · ")}</p>
                    ) : null}
                    <div className="mt-2">
                      {link.state === "suggested" ? (
                        <LinkActions findingId={finding.id} linkId={link.id} />
                      ) : (
                        <Badge tone="success">Accepted link</Badge>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="mt-2 text-xs text-muted">
                No likely duplicates across tools on this target yet. Suggestions appear after ingesting
                findings from a second tool.
              </p>
            )}
            {dismissedLinks.length ? (
              <p className="mt-2 text-[10px] text-faint">{dismissedLinks.length} dismissed link(s)</p>
            ) : null}
          </Card>
        </div>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card className="p-5">
          <SectionTitle>Activity</SectionTitle>
          {finding.events.length ? (
            <ol className="mt-3 space-y-3">
              {finding.events.map((event) => (
                <li key={event.id} className="flex gap-3">
                  <span className="mt-1 h-2 w-2 shrink-0 rounded-full bg-accent/60" />
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-baseline gap-x-2">
                      <span className="text-sm font-medium">{EVENT_LABEL[event.kind] ?? humanize(event.kind)}</span>
                      {event.fromStatus || event.toStatus ? (
                        <span className="text-[11px] text-muted">
                          {event.fromStatus?.replaceAll("_", " ") ?? "—"} → {event.toStatus?.replaceAll("_", " ") ?? "—"}
                        </span>
                      ) : null}
                      {event.fromVerification || event.toVerification ? (
                        <span className="text-[11px] text-muted">
                          {event.fromVerification?.replaceAll("_", " ") ?? "—"} →{" "}
                          {event.toVerification?.replaceAll("_", " ") ?? "—"}
                        </span>
                      ) : null}
                    </div>
                    {event.note ? <p className="mt-0.5 whitespace-pre-wrap text-xs text-muted">{event.note}</p> : null}
                    <p className="mt-0.5 text-[10px] text-faint">
                      {event.actorLabel ?? event.actorType} · {formatDate(event.createdAt)}
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          ) : (
            <p className="mt-2 text-xs text-faint">No activity recorded.</p>
          )}
        </Card>

        <Card className="p-5">
          <SectionTitle>Run history</SectionTitle>
          {finding.occurrences.length ? (
            <div className="mt-2 divide-y divide-line">
              {finding.occurrences.map((occurrence) => (
                <div key={occurrence.id} className="flex items-center justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <Link href={`/runs/${occurrence.run.id}`} className="text-sm hover:text-accent">
                      {occurrence.run.externalId}
                    </Link>
                    <p className="text-[11px] text-muted">
                      {occurrence.run.tool}
                      {occurrence.run.sourceRef ? ` · ${occurrence.run.sourceRef}` : ""}
                    </p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <Badge tone={occurrence.detected ? "success" : "neutral"}>
                      {occurrence.detected ? "Detected" : "Not detected"}
                    </Badge>
                    <span className="text-[11px] text-faint">{formatRelative(occurrence.run.createdAt)}</span>
                  </div>
                </div>
              ))}
            </div>
          ) : (
            <p className="mt-2 text-xs text-faint">No run history.</p>
          )}
        </Card>
      </div>

      <Card className="mt-4 p-5">
        <SectionTitle>Verification history</SectionTitle>
        {finding.verifications.length ? (
          <div className="mt-3 space-y-3">
            {finding.verifications.map((verification) => (
              <div key={verification.id} className="rounded-lg border border-line bg-canvas/50 p-3">
                <div className="flex flex-wrap items-center gap-2">
                  <Badge tone={verification.result === "verified" ? "success" : verification.result === "failed" ? "critical" : "warning"}>
                    {humanize(verification.result)}
                  </Badge>
                  <span className="text-xs text-muted">method: {verification.method}</span>
                  <span className="text-[10px] text-faint">
                    {verification.actorLabel ?? verification.actorType} · {formatDate(verification.createdAt)}
                  </span>
                </div>
                {verification.note ? <p className="mt-1.5 whitespace-pre-wrap text-sm">{verification.note}</p> : null}
                {verification.evidence ? (
                  <pre className="mt-2 overflow-x-auto rounded bg-white p-2 font-mono text-[11px] ring-1 ring-line">
                    {JSON.stringify(verification.evidence, null, 2)}
                  </pre>
                ) : null}
              </div>
            ))}
          </div>
        ) : (
          <p className="mt-2 text-xs text-faint">No verification recorded yet.</p>
        )}
      </Card>
    </div>
  );
}
