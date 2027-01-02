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

const LABEL = "mb-1 block text-[10px] font-semibold uppercase tracking-wide text-faint";

function SelectField({
  label,
  value,
  onChange,
  options,
  prefix,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  options: string[];
  prefix?: string;
}) {
  return (
    <label className="block">
      <span className={LABEL}>{label}</span>
      <select value={value} onChange={(event) => onChange(event.target.value)} className={`${selectClass} w-full`}>
        {options.map((option) => (
          <option key={option} value={option}>
            {prefix ? `${prefix}: ` : ""}
            {option.replaceAll("_", " ")}
          </option>
        ))}
      </select>
    </label>
  );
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
      setMessage(`Context saved; decision lane is now ${payload.packet?.lane ?? "updated"}.`);
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not update context");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-3">
      <p className="text-xs text-muted">
        Record what is actually known. Missing values stay <span className="font-medium text-ink">unknown</span> and
        are never treated as low risk.
      </p>
      <div className="grid grid-cols-2 gap-2">
        <SelectField label="Exposure" value={exposure} onChange={setExposure} options={EXPOSURES} />
        <SelectField label="Reachability" value={reachability} onChange={setReachability} options={REACHABILITIES} />
        <SelectField
          label="Environment override"
          value={environment}
          onChange={setEnvironment}
          options={ENVIRONMENTS}
        />
        <SelectField label="Dependency scope" value={scope} onChange={setScope} options={SCOPES} />
        <SelectField label="Method" value={method} onChange={setMethod} options={METHODS} />
        <SelectField label="Confidence" value={confidence} onChange={setConfidence} options={CONFIDENCES} />
      </div>
      <label className="block">
        <span className={LABEL}>Source</span>
        <input
          value={source}
          onChange={(event) => setSource(event.target.value)}
          placeholder="e.g. appsec review, runtime inventory"
          className={inputClass}
        />
      </label>
      <label className="block">
        <span className={LABEL}>Note</span>
        <input
          value={note}
          onChange={(event) => setNote(event.target.value)}
          placeholder="Why this context is true, and what was checked"
          className={inputClass}
        />
      </label>
      <div className="flex flex-wrap items-center gap-2">
        <Button type="button" size="sm" variant="primary" onClick={save} disabled={pending}>
          {pending ? <Loader2 size={13} className="animate-spin" /> : <Save size={13} />}
          Save context
        </Button>
        {message ? <span className="text-xs text-success">{message}</span> : null}
        {error ? <span className="text-xs text-critical">{error}</span> : null}
      </div>
    </div>
  );
}
