"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Plus } from "lucide-react";
import { Button, selectClass } from "@/components/ui";

interface Plan {
  id: string;
  action_type: string;
  status: string;
  summary: string;
  action: unknown;
  validation: unknown;
  rollback: unknown;
  estimated_effort: string;
  breaking_risk: string;
  owner: string | null;
  actual_effort_minutes: number | null;
}

const STATUSES = ["proposed", "accepted", "in_progress", "completed", "rejected"];

function humanize(value: string): string {
  return value.replaceAll("_", " ");
}

function displayValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  if (Array.isArray(value)) {
    if (value.every((entry) => typeof entry === "string" || typeof entry === "number")) {
      return value.join(", ");
    }
    return JSON.stringify(value);
  }
  return JSON.stringify(value);
}

function DetailBlock({ label, data }: { label: string; data: unknown }) {
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    if (!data) return null;
    return (
      <div>
        <div className="text-[10px] font-semibold uppercase tracking-wide text-faint">{label}</div>
        <p className="mt-0.5 text-xs text-muted">{displayValue(data)}</p>
      </div>
    );
  }
  const entries = Object.entries(data as Record<string, unknown>).filter(([, value]) => value !== undefined && value !== null);
  if (!entries.length) return null;
  return (
    <div>
      <div className="text-[10px] font-semibold uppercase tracking-wide text-faint">{label}</div>
      <dl className="mt-1 space-y-1">
        {entries.map(([key, value]) => (
          <div key={key} className="grid grid-cols-[120px_minmax(0,1fr)] gap-2 text-xs">
            <dt className="text-faint">{humanize(key)}</dt>
            <dd className="break-words text-muted">{displayValue(value)}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export function RemediationPlanCard({
  vulnerabilityId,
  plans,
}: {
  vulnerabilityId: string;
  plans: Plan[];
}) {
  const router = useRouter();
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function action(key: string, fn: () => Promise<Response>, done?: () => void) {
    setPending(key);
    setError(null);
    try {
      const response = await fn();
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Request failed");
      done?.();
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Request failed");
    } finally {
      setPending(null);
    }
  }

  async function updatePlan(planId: string, body: Record<string, unknown>) {
    await action(`update:${planId}`, () =>
      fetch(`/api/v1/remediation-plans/${planId}`, {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      }),
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-xs text-muted">
          Draft a concrete fix with validation and rollback. Completing a plan does not mark the finding fixed;
          verification stays a separate step.
        </p>
        <Button
          type="button"
          size="sm"
          variant="primary"
          disabled={pending !== null}
          onClick={() =>
            action("draft", () =>
              fetch(`/api/v1/vulnerabilities/${vulnerabilityId}/remediation-plans`, {
                method: "POST",
                headers: { "content-type": "application/json" },
                body: "{}",
              }),
            )
          }
        >
          {pending === "draft" ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
          Generate draft plan
        </Button>
      </div>
      {plans.length ? (
        <div className="space-y-3">
          {plans.map((plan) => (
            <div key={plan.id} className="rounded-lg border border-line p-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="text-xs font-semibold text-ink">{humanize(plan.action_type)}</div>
                  <p className="mt-0.5 text-xs text-muted">{plan.summary}</p>
                </div>
                <span className="rounded-full bg-canvas px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-muted">
                  {humanize(plan.status)}
                </span>
              </div>
              <div className="mt-3 grid gap-3 border-t border-line pt-3">
                <DetailBlock label="Action" data={plan.action} />
                <DetailBlock label="Validation" data={plan.validation} />
                <DetailBlock label="Rollback" data={plan.rollback} />
              </div>
              <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-line pt-3">
                <select
                  aria-label="Plan status"
                  defaultValue={plan.status}
                  onChange={(event) => updatePlan(plan.id, { status: event.target.value })}
                  className={`${selectClass} h-8 text-xs`}
                >
                  {STATUSES.map((status) => (
                    <option key={status} value={status}>
                      {humanize(status)}
                    </option>
                  ))}
                </select>
                {plan.status !== "completed" ? (
                  <Button
                    type="button"
                    size="sm"
                    variant="secondary"
                    disabled={pending !== null}
                    onClick={() => updatePlan(plan.id, { status: "completed" })}
                  >
                    Mark completed
                  </Button>
                ) : null}
                <span className="ml-auto text-[10px] text-faint">
                  effort estimate: {humanize(plan.estimated_effort)}
                  {plan.actual_effort_minutes !== null ? ` · recorded ${plan.actual_effort_minutes}m` : ""}
                </span>
              </div>
            </div>
          ))}
        </div>
      ) : (
        <p className="text-xs text-faint">No remediation plans yet.</p>
      )}
      {error ? <p className="text-xs text-critical">{error}</p> : null}
    </div>
  );
}
