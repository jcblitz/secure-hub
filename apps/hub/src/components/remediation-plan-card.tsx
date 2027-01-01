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
      {plans.length ? (
        <div className="space-y-2">
          {plans.map((plan) => (
            <div key={plan.id} className="rounded-lg border border-line p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-ink">{plan.action_type.replaceAll("_", " ")}</div>
                <span className="text-[10px] uppercase tracking-wide text-faint">{plan.status}</span>
              </div>
              <p className="mt-1 text-xs text-muted">{plan.summary}</p>
              <pre className="mt-2 max-h-[160px] overflow-auto rounded bg-canvas p-2 font-mono text-[10px] text-muted">
                {JSON.stringify({ action: plan.action, validation: plan.validation, rollback: plan.rollback }, null, 2)}
              </pre>
              <div className="mt-2 flex flex-wrap items-center gap-1.5">
                <select
                  defaultValue={plan.status}
                  onChange={(event) => updatePlan(plan.id, { status: event.target.value })}
                  className={`${selectClass} h-8 text-xs`}
                >
                  {STATUSES.map((status) => (
                    <option key={status} value={status}>{status.replaceAll("_", " ")}</option>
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
