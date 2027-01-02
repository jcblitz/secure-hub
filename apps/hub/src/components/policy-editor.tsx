"use client";

import { useState } from "react";
import { Loader2, Save } from "lucide-react";
import { Button, inputClass } from "@/components/ui";

export function PolicyEditor({ initialPolicy }: { initialPolicy: unknown }) {
  const [text, setText] = useState(`${JSON.stringify(initialPolicy, null, 2)}\n`);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function save() {
    setPending(true);
    setError(null);
    setMessage(null);
    try {
      let payload: unknown;
      try {
        payload = JSON.parse(text);
      } catch (parseError) {
        throw new Error(`Invalid JSON: ${parseError instanceof Error ? parseError.message : String(parseError)}`);
      }
      const response = await fetch("/api/v1/policy", {
        method: "PUT",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      const body = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(body?.error?.message ?? "Could not update policy");
      }
      setMessage(`Saved policy v${body.policy.version}; recomputed ${body.recomputed} packets.`);
      setText(`${JSON.stringify(body.policy, null, 2)}\n`);
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not update policy");
    } finally {
      setPending(false);
    }
  }

  return (
    <div>
      <textarea
        value={text}
        onChange={(event) => setText(event.target.value)}
        rows={18}
        spellCheck={false}
        className="w-full rounded-lg border border-line-strong bg-[#0f172a] p-3 font-mono text-[11px] leading-5 text-slate-200 focus:border-accent focus:outline-none"
      />
      <div className="mt-2 flex flex-wrap items-center gap-2">
        <Button type="button" variant="primary" size="sm" onClick={save} disabled={pending}>
          {pending ? <Loader2 size={13} className="animate-spin" /> : <Save size={13} />}
          Save policy
        </Button>
        {message ? <span className="text-xs text-success">{message}</span> : null}
        {error ? <span className="text-xs text-critical">{error}</span> : null}
      </div>
    </div>
  );
}
