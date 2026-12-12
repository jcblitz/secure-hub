"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Plus, X } from "lucide-react";
import { Button, inputClass } from "@/components/ui";

export function LabelsEditor({
  slug,
  labels,
}: {
  slug: string;
  labels: Array<{ name: string }>;
}) {
  const router = useRouter();
  const [value, setValue] = useState("");
  const [pending, setPending] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function update(body: { add?: string[]; remove?: string[] }, key: string) {
    setPending(key);
    setError(null);
    try {
      const response = await fetch(`/api/v1/targets/${encodeURIComponent(slug)}/labels`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not update labels");
      setValue("");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not update labels");
    } finally {
      setPending(null);
    }
  }

  return (
    <div>
      <div className="flex flex-wrap items-center gap-1.5">
        {labels.length ? (
          labels.map((label) => (
            <span
              key={label.name}
              className="inline-flex items-center gap-1 rounded-full bg-accent-soft px-2 py-0.5 text-[11px] font-medium text-accent-ink"
            >
              {label.name}
              <button
                type="button"
                aria-label={`Remove ${label.name}`}
                disabled={pending !== null}
                onClick={() => update({ remove: [label.name] }, `remove:${label.name}`)}
                className="text-accent-ink/60 hover:text-accent-ink"
              >
                {pending === `remove:${label.name}` ? <Loader2 size={10} className="animate-spin" /> : <X size={10} />}
              </button>
            </span>
          ))
        ) : (
          <span className="text-xs text-faint">No labels</span>
        )}
      </div>
      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (value.trim()) void update({ add: [value.trim()] }, "add");
        }}
        className="mt-2 flex gap-2"
      >
        <input
          value={value}
          onChange={(event) => setValue(event.target.value)}
          placeholder="owner:platform"
          className={`${inputClass} h-8 text-xs`}
        />
        <Button type="submit" size="sm" variant="secondary" disabled={pending !== null || !value.trim()}>
          <Plus size={12} /> Add
        </Button>
      </form>
      {error ? <p className="mt-1 text-[11px] text-critical">{error}</p> : null}
    </div>
  );
}
