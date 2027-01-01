"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Save } from "lucide-react";
import { Button, inputClass, selectClass } from "@/components/ui";

const EXPOSURES = ["unknown", "internet", "authenticated", "internal", "privileged"];
const REACHABILITIES = ["unknown", "reachable", "unreachable"];
const ENVIRONMENTS = ["unknown", "prod", "staging", "dev", "test"];
const SCOPES = ["unknown", "runtime", "dev", "test"];
const METHODS = ["manual", "import", "lockfile", "call_graph", "runtime_agent", "tool", "other"];
const CONFIDENCES = ["unknown", "high", "medium", "low"];

export interface ContextValues {
  exposure: string;
  environment: string | null;
  reachability: string;
  dependency_scope: string;
  method: string;
  source: string;
  confidence: string;
  note?: string | null;
}

export function ContextForm({
  vulnerabilityId,
  initial,
}: {
  vulnerabilityId: string;
  initial: ContextValues | null;
}) {
  const router = useRouter();
  const [exposure, setExposure] = useState(initial?.exposure ?? "unknown");
  const [environment, setEnvironment] = useState(initial?.environment ?? "unknown");
  const [reachability, setReachability] = useState(initial?.reachability ?? "unknown");
  const [scope, setScope] = useState(initial?.dependency_scope ?? "unknown");
  const [method, setMethod] = useState(initial?.method ?? "manual");
  const [source, setSource] = useState(initial?.source ?? "manual");
  const [confidence, setConfidence] = useState(initial?.confidence ?? "unknown");
  const [note, setNote] = useState(initial?.note ?? "");
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setPending(true);
    setError(null);
    setMessage(null);
    try {
      const response = await fetch(`/api/v1/vulnerabilities/${vulnerabilityId}/context`, {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          exposure,
          environment,
          reachability,
          dependency_scope: scope,
          method,
          source,
          confidence,
          note: note || undefined,
        }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not update context");
      setMessage(`Context saved; lane ${payload.packet?.lane ?? "updated"}.`);
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not update context");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-2">
      <div className="grid grid-cols-2 gap-2">
        <select value={exposure} onChange={(event) => setExposure(event.target.value)} className={selectClass}>
          {EXPOSURES.map((value) => (
            <option key={value} value={value}>exposure: {value}</option>
          ))}
        </select>
        <select value={reachability} onChange={(event) => setReachability(event.target.value)} className={selectClass}>
          {REACHABILITIES.map((value) => (
            <option key={value} value={value}>reachability: {value}</option>
          ))}
        </select>
        <select value={environment} onChange={(event) => setEnvironment(event.target.value)} className={selectClass}>
          {ENVIRONMENTS.map((value) => (
            <option key={value} value={value}>environment: {value}</option>
          ))}
        </select>
        <select value={scope} onChange={(event) => setScope(event.target.value)} className={selectClass}>
          {SCOPES.map((value) => (
            <option key={value} value={value}>scope: {value}</option>
          ))}
        </select>
        <select value={method} onChange={(event) => setMethod(event.target.value)} className={selectClass}>
          {METHODS.map((value) => (
            <option key={value} value={value}>method: {value}</option>
          ))}
        </select>
        <select value={confidence} onChange={(event) => setConfidence(event.target.value)} className={selectClass}>
          {CONFIDENCES.map((value) => (
            <option key={value} value={value}>confidence: {value}</option>
          ))}
        </select>
      </div>
      <input value={source} onChange={(event) => setSource(event.target.value)} placeholder="Source" className={inputClass} />
      <input value={note} onChange={(event) => setNote(event.target.value)} placeholder="Context note" className={inputClass} />
      <Button type="button" size="sm" variant="primary" onClick={save} disabled={pending}>
        {pending ? <Loader2 size={13} className="animate-spin" /> : <Save size={13} />}
        Save context
      </Button>
      {message ? <p className="text-xs text-success">{message}</p> : null}
      {error ? <p className="text-xs text-critical">{error}</p> : null}
    </div>
  );
}
