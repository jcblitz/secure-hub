import type { ReactNode } from "react";
import { Card, SectionTitle } from "@/components/ui";
import { Markdown } from "@/components/markdown";
import { humanize } from "@/lib/format";

function record(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function isNonEmpty(value: unknown): boolean {
  if (value === null || value === undefined || value === "") return false;
  if (Array.isArray(value)) return value.length > 0;
  if (typeof value === "object") return Object.keys(value as Record<string, unknown>).length > 0;
  return true;
}

function TextBlock({ value }: { value: string }) {
  return <p className="whitespace-pre-wrap text-sm leading-6 text-ink">{value}</p>;
}

function CodeBlock({ value }: { value: string }) {
  return (
    <pre className="overflow-x-auto rounded-lg bg-[#0f172a] px-3 py-2.5 font-mono text-xs leading-5 text-slate-200">
      {value}
    </pre>
  );
}

function GenericValue({ value, depth = 0 }: { value: unknown; depth?: number }): ReactNode {
  if (value === null || value === undefined) return <span className="text-faint">—</span>;
  if (typeof value === "string") {
    return value.includes("\n") || value.length > 120 ? <TextBlock value={value} /> : <span className="text-sm">{value}</span>;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return <span className="text-sm">{String(value)}</span>;
  }
  if (Array.isArray(value)) {
    if (!value.length) return <span className="text-faint">—</span>;
    if (value.every((entry) => typeof entry === "string" || typeof entry === "number")) {
      return (
        <ul className="list-disc space-y-1 pl-5 text-sm">
          {value.map((entry, index) => (
            <li key={index}>{String(entry)}</li>
          ))}
        </ul>
      );
    }
    return (
      <div className="space-y-2">
        {value.map((entry, index) => (
          <div key={index} className="rounded-lg border border-line bg-canvas/60 p-2.5">
            <GenericValue value={entry} depth={depth + 1} />
          </div>
        ))}
      </div>
    );
  }
  const object = record(value);
  if (!object) return <span className="text-sm">{String(value)}</span>;
  return (
    <dl className="space-y-1.5">
      {Object.entries(object).map(([key, entry]) => (
        <div key={key} className={depth > 2 ? "" : "grid grid-cols-[150px_1fr] gap-3"}>
          <dt className="text-xs font-medium text-muted">{humanize(key)}</dt>
          <dd className="min-w-0 text-sm">{GenericValue({ value: entry, depth: depth + 1 })}</dd>
        </div>
      ))}
    </dl>
  );
}

function TraceList({ trace }: { trace: unknown[] }) {
  return (
    <ol className="space-y-2">
      {trace.map((entry, index) => {
        const item = record(entry) ?? {};
        const file = typeof item.file === "string" ? item.file : "";
        const line = typeof item.line === "number" ? `:${item.line}` : "";
        return (
          <li key={index} className="rounded-lg border border-line bg-canvas/60 p-3">
            <div className="flex flex-wrap items-center gap-2">
              {typeof item.kind === "string" ? (
                <span className="rounded bg-accent-soft px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-accent-ink">
                  {item.kind}
                </span>
              ) : null}
              {file ? (
                <code className="rounded bg-white px-1.5 py-0.5 text-[11px] text-ink ring-1 ring-line">
                  {file}
                  {line}
                </code>
              ) : null}
              {typeof item.scope === "string" ? <span className="text-[11px] text-muted">{item.scope}</span> : null}
            </div>
            {typeof item.description === "string" ? (
              <p className="mt-1.5 text-sm text-ink">{item.description}</p>
            ) : null}
          </li>
        );
      })}
    </ol>
  );
}

export function EvidenceSection({ evidence }: { evidence: unknown }) {
  const data = record(evidence);
  if (!data || !Object.keys(data).length) return null;

  const trace = Array.isArray(data.trace) ? data.trace : null;
  const items = Array.isArray(data.items) ? data.items : null;
  const report = typeof data.report === "string" ? data.report : null;
  const summary = typeof data.summary === "string" ? data.summary : null;
  const known = new Set(["trace", "items", "report", "summary"]);
  const rest = Object.fromEntries(Object.entries(data).filter(([key, value]) => !known.has(key) && isNonEmpty(value)));

  return (
    <Card className="p-5">
      <SectionTitle>Evidence</SectionTitle>
      <div className="mt-3 space-y-4">
        {summary ? <TextBlock value={summary} /> : null}
        {trace?.length ? (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-faint">Attack path</h3>
            <TraceList trace={trace} />
          </div>
        ) : null}
        {items?.length ? (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-faint">Evidence locations</h3>
            <ul className="space-y-1.5">
              {items.map((entry, index) => {
                const item = record(entry) ?? {};
                return (
                  <li key={index} className="flex flex-wrap items-baseline gap-2 text-sm">
                    <code className="rounded bg-canvas px-1.5 py-0.5 text-[11px] ring-1 ring-line">
                      {typeof item.file === "string" ? item.file : "location"}
                      {typeof item.line === "number" ? `:${item.line}` : ""}
                    </code>
                    <span>{typeof item.description === "string" ? item.description : ""}</span>
                  </li>
                );
              })}
            </ul>
          </div>
        ) : null}
        {report ? (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-faint">Report</h3>
            <Markdown>{report}</Markdown>
          </div>
        ) : null}
        {Object.keys(rest).length ? <GenericValue value={rest} /> : null}
      </div>
    </Card>
  );
}

export function ExecutionSection({ execution }: { execution: unknown }) {
  const data = record(execution);
  if (!data || !Object.keys(data).length) return null;
  const instructions = Array.isArray(data.instructions) ? data.instructions : [];
  const payloads = Array.isArray(data.payloads) ? data.payloads : [];
  return (
    <Card className="p-5">
      <SectionTitle>Reproduction</SectionTitle>
      <div className="mt-3 space-y-3">
        {typeof data.attacker_perspective === "string" ? (
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-faint">Attacker perspective</h3>
            <p className="mt-1 text-sm">{data.attacker_perspective}</p>
          </div>
        ) : null}
        {payloads.length ? (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-faint">Payloads</h3>
            <div className="space-y-1.5">
              {payloads.map((payload, index) => (
                <CodeBlock key={index} value={typeof payload === "string" ? payload : JSON.stringify(payload)} />
              ))}
            </div>
          </div>
        ) : null}
        {instructions.length ? (
          <div>
            <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-faint">Instructions</h3>
            <ol className="list-decimal space-y-1 pl-5 text-sm">
              {instructions.map((instruction, index) => (
                <li key={index}>{typeof instruction === "string" ? instruction : JSON.stringify(instruction)}</li>
              ))}
            </ol>
          </div>
        ) : null}
        {typeof data.observed_result === "string" ? (
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wide text-faint">Observed result</h3>
            <p className="mt-1 text-sm">{data.observed_result}</p>
          </div>
        ) : null}
        <GenericValue
          value={Object.fromEntries(
            Object.entries(data).filter(
              ([key]) => !["attacker_perspective", "payloads", "instructions", "observed_result"].includes(key),
            ),
          )}
        />
      </div>
    </Card>
  );
}

export function RemediationSection({ remediation }: { remediation: unknown }) {
  const data = record(remediation);
  if (!data || !Object.keys(data).length) return null;
  const strategy = typeof data.strategy === "string" ? data.strategy : null;
  const changes = Array.isArray(data.code_changes) ? data.code_changes : [];
  return (
    <Card className="p-5">
      <SectionTitle>Remediation</SectionTitle>
      <div className="mt-3 space-y-3">
        {strategy ? <Markdown>{strategy}</Markdown> : null}
        {changes.map((change, index) => {
          const item = record(change) ?? {};
          return (
            <div key={index}>
              <h3 className="mb-1.5 text-xs font-semibold text-muted">
                {typeof item.file_name === "string" ? item.file_name : `Change ${index + 1}`}
              </h3>
              <CodeBlock value={typeof item.fixed_code === "string" ? item.fixed_code : ""} />
            </div>
          );
        })}
        <GenericValue
          value={Object.fromEntries(
            Object.entries(data).filter(([key]) => key !== "strategy" && key !== "code_changes"),
          )}
        />
      </div>
    </Card>
  );
}

export function ConditionsSection({ conditions }: { conditions: unknown }) {
  if (!Array.isArray(conditions) || !conditions.length) return null;
  return (
    <Card className="p-5">
      <SectionTitle>Conditions</SectionTitle>
      <ul className="mt-3 space-y-2">
        {conditions.map((condition, index) => {
          const item = record(condition) ?? {};
          return (
            <li key={index} className="flex items-start gap-2 text-sm">
              <span className="mt-0.5 rounded bg-info-soft px-1.5 py-0.5 text-[10px] font-medium text-info">
                {typeof item.kind === "string" ? humanize(item.kind) : "condition"}
              </span>
              <span>{typeof item.description === "string" ? item.description : JSON.stringify(item)}</span>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

export function SeveritySection({
  severityDetail,
  confidence,
}: {
  severityDetail: unknown;
  confidence: string | null;
}) {
  const data = record(severityDetail);
  if ((!data || !Object.keys(data).length) && !confidence) return null;
  const likelihood = record(data?.likelihood);
  const impact = record(data?.impact);
  return (
    <Card className="p-5">
      <SectionTitle>Severity rationale</SectionTitle>
      <div className="mt-3 space-y-3 text-sm">
        {likelihood ? (
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-faint">Likelihood</span>
              <span className="rounded bg-canvas px-1.5 py-0.5 text-[10px] font-semibold uppercase">
                {typeof likelihood.score === "string" ? likelihood.score : "—"}
              </span>
            </div>
            {typeof likelihood.reason === "string" ? <p className="mt-1 text-muted">{likelihood.reason}</p> : null}
          </div>
        ) : null}
        {impact ? (
          <div>
            <div className="flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wide text-faint">Impact</span>
              <span className="rounded bg-canvas px-1.5 py-0.5 text-[10px] font-semibold uppercase">
                {typeof impact.score === "string" ? impact.score : "—"}
              </span>
            </div>
            {typeof impact.reason === "string" ? <p className="mt-1 text-muted">{impact.reason}</p> : null}
          </div>
        ) : null}
        {confidence ? (
          <div>
            <span className="text-xs font-semibold uppercase tracking-wide text-faint">Confidence</span>
            <p className="mt-1">{confidence}</p>
          </div>
        ) : null}
        {data ? (
          <GenericValue
            value={Object.fromEntries(
              Object.entries(data).filter(([key]) => key !== "likelihood" && key !== "impact" && key !== "overall_severity"),
            )}
          />
        ) : null}
      </div>
    </Card>
  );
}
