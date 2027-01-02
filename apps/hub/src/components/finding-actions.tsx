"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import type { FindingStatus, VerificationStatus } from "@secure-hub/contracts";
import { Check, Copy, Loader2, Send } from "lucide-react";
import { Button, Card, SectionTitle, inputClass, selectClass } from "@/components/ui";

const STATUSES: FindingStatus[] = [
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

const METHODS = ["rerun", "artex_retest", "manual", "other"] as const;

async function request(url: string, options: RequestInit) {
  const response = await fetch(url, {
    ...options,
    headers: { "content-type": "application/json", ...(options.headers ?? {}) },
  });
  const payload = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(payload?.error?.message ?? "Request failed");
  }
  return payload;
}

export function FindingActions({
  findingId,
  status,
  verificationStatus,
}: {
  findingId: string;
  status: FindingStatus;
  verificationStatus: VerificationStatus;
}) {
  const router = useRouter();
  const [statusValue, setStatusValue] = useState<FindingStatus>(status);
  const [statusNote, setStatusNote] = useState("");
  const [riskUntil, setRiskUntil] = useState("");
  const [riskReason, setRiskReason] = useState("");
  const [verificationResult, setVerificationResult] = useState<"verified" | "failed" | "blocked">("verified");
  const [verificationMethod, setVerificationMethod] = useState<(typeof METHODS)[number]>("rerun");
  const [verificationNote, setVerificationNote] = useState("");
  const [verificationRunId, setVerificationRunId] = useState("");
  const [verificationForce, setVerificationForce] = useState(false);
  const [verificationReason, setVerificationReason] = useState("");
  const [note, setNote] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState<"remediate" | "verify" | null>(null);

  async function run(key: string, action: () => Promise<unknown>, success: string) {
    setPending(key);
    setError(null);
    setMessage(null);
    try {
      await action();
      setMessage(success);
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Request failed");
    } finally {
      setPending(null);
    }
  }

  async function copyPrompt(task: "remediate" | "verify") {
    setError(null);
    try {
      const response = await fetch(`/api/v1/findings/${findingId}/prompt?task=${task}`);
      if (!response.ok) throw new Error("Could not generate the prompt");
      const text = await response.text();
      await navigator.clipboard.writeText(text);
      setCopied(task);
      window.setTimeout(() => setCopied(null), 2500);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not copy the prompt");
    }
  }

  return (
    <div className="space-y-4">
      <Card className="p-4">
        <SectionTitle>Agent prompt</SectionTitle>
        <p className="mt-1.5 text-xs leading-5 text-muted">
          Copy a ready-to-paste task for a coding agent. Credentials stay in the environment; the prompt
          never embeds a token.
        </p>
        <div className="mt-3 grid gap-2">
          <Button
            type="button"
            variant="primary"
            size="sm"
            onClick={() => copyPrompt("remediate")}
            className="justify-start"
          >
            {copied === "remediate" ? <Check size={14} /> : <Copy size={14} />}
            {copied === "remediate" ? "Copied remediation prompt" : "Copy remediation prompt"}
          </Button>
          <Button type="button" variant="secondary" size="sm" onClick={() => copyPrompt("verify")} className="justify-start">
            {copied === "verify" ? <Check size={14} /> : <Copy size={14} />}
            {copied === "verify" ? "Copied verification prompt" : "Copy verification prompt"}
          </Button>
        </div>
      </Card>

      <Card className="p-4">
        <SectionTitle>Triage status</SectionTitle>
        <p className="mt-1 text-xs text-muted">Current: {status.replaceAll("_", " ")}</p>
        <div className="mt-3 space-y-2">
          <select
            value={statusValue}
            onChange={(event) => setStatusValue(event.target.value as FindingStatus)}
            className={`${selectClass} w-full`}
          >
            {STATUSES.map((value) => (
              <option key={value} value={value}>
                {value.replaceAll("_", " ")}
              </option>
            ))}
          </select>
          {statusValue === "risk_accepted" ? (
            <>
              <input
                type="date"
                value={riskUntil}
                onChange={(event) => setRiskUntil(event.target.value)}
                className={inputClass}
                aria-label="Risk acceptance expiry"
              />
              <input
                value={riskReason}
                onChange={(event) => setRiskReason(event.target.value)}
                placeholder="Reason for risk acceptance (required)"
                className={inputClass}
              />
            </>
          ) : null}
          <input
            value={statusNote}
            onChange={(event) => setStatusNote(event.target.value)}
            placeholder="Optional note for the timeline"
            className={inputClass}
          />
          <Button
            type="button"
            size="sm"
            disabled={
              pending === "status" ||
              (statusValue === "risk_accepted" && (!riskUntil || !riskReason.trim()))
            }
            onClick={() =>
              run(
                "status",
                () =>
                  request(`/api/v1/findings/${findingId}`, {
                    method: "PATCH",
                    body: JSON.stringify({
                      status: statusValue,
                      note: statusNote || undefined,
                      risk_accepted_until: riskUntil || undefined,
                      risk_accepted_reason: riskReason || undefined,
                    }),
                  }),
                "Status updated",
              )
            }
          >
            {pending === "status" ? <Loader2 size={14} className="animate-spin" /> : null}
            Update status
          </Button>
        </div>
      </Card>

      <Card className="p-4">
        <SectionTitle>Record verification</SectionTitle>
        <p className="mt-1 text-xs text-muted">
          Current: {verificationStatus.replaceAll("_", " ")}. Verification is a separate check from the fix itself.
        </p>
        <div className="mt-3 space-y-2">
          <select
            value={verificationResult}
            onChange={(event) => setVerificationResult(event.target.value as "verified" | "failed" | "blocked")}
            className={`${selectClass} w-full`}
          >
            <option value="verified">Verified fixed</option>
            <option value="failed">Still reproducible</option>
            <option value="blocked">Blocked</option>
          </select>
          <select
            value={verificationMethod}
            onChange={(event) => setVerificationMethod(event.target.value as (typeof METHODS)[number])}
            className={`${selectClass} w-full`}
          >
            {METHODS.map((method) => (
              <option key={method} value={method}>
                method: {method.replaceAll("_", " ")}
              </option>
            ))}
          </select>
          <input
            value={verificationRunId}
            onChange={(event) => setVerificationRunId(event.target.value)}
            placeholder="Rerun run ID (required for coverage-checked rerun verification)"
            className={inputClass}
          />
          <label className="flex items-center gap-1.5 text-[11px] text-muted">
            <input
              type="checkbox"
              checked={verificationForce}
              onChange={(event) => setVerificationForce(event.target.checked)}
            />
            Override coverage gate (requires reason)
          </label>
          {verificationForce ? (
            <input
              value={verificationReason}
              onChange={(event) => setVerificationReason(event.target.value)}
              placeholder="Reason for overriding coverage"
              className={inputClass}
            />
          ) : null}
          <textarea
            value={verificationNote}
            onChange={(event) => setVerificationNote(event.target.value)}
            placeholder="What did you run and observe?"
            className="min-h-[72px] w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-faint focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/15"
          />
          <Button
            type="button"
            size="sm"
            disabled={pending === "verification"}
            onClick={() =>
              run(
                "verification",
                () =>
                  request(`/api/v1/findings/${findingId}/verification`, {
                    method: "POST",
                    body: JSON.stringify({
                      result: verificationResult,
                      method: verificationMethod,
                      note: verificationNote || undefined,
                      run_id: verificationRunId || undefined,
                      force: verificationForce || undefined,
                      reason: verificationReason || undefined,
                    }),
                  }),
                "Verification recorded",
              )
            }
          >
            {pending === "verification" ? <Loader2 size={14} className="animate-spin" /> : null}
            Record verification
          </Button>
        </div>
      </Card>

      <Card className="p-4">
        <SectionTitle>Add a note</SectionTitle>
        <div className="mt-3 space-y-2">
          <textarea
            value={note}
            onChange={(event) => setNote(event.target.value)}
            placeholder="Context for the next person or agent"
            className="min-h-[64px] w-full rounded-lg border border-line-strong bg-surface px-3 py-2 text-sm text-ink placeholder:text-faint focus:border-accent focus:outline-none focus:ring-2 focus:ring-accent/15"
          />
          <Button
            type="button"
            variant="secondary"
            size="sm"
            disabled={pending === "note" || !note.trim()}
            onClick={() =>
              run(
                "note",
                () =>
                  request(`/api/v1/findings/${findingId}/notes`, {
                    method: "POST",
                    body: JSON.stringify({ note }),
                  }),
                "Note added",
              )
            }
          >
            {pending === "note" ? <Loader2 size={14} className="animate-spin" /> : <Send size={14} />}
            Add note
          </Button>
        </div>
      </Card>

      {message ? (
        <p className="rounded-lg border border-success/20 bg-success-soft px-3 py-2 text-xs text-success">{message}</p>
      ) : null}
      {error ? (
        <p className="rounded-lg border border-critical/20 bg-critical-soft px-3 py-2 text-xs text-critical">{error}</p>
      ) : null}
    </div>
  );
}
