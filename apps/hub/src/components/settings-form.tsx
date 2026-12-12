"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2 } from "lucide-react";
import { Button, Card, SectionTitle, inputClass } from "@/components/ui";

export function SettingsForm({
  artexBaseUrl,
  publicBaseUrl,
}: {
  artexBaseUrl: string;
  publicBaseUrl: string;
}) {
  const router = useRouter();
  const [value, setValue] = useState(artexBaseUrl);
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function save(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setMessage(null);
    setError(null);
    try {
      const response = await fetch("/api/v1/settings", {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ artex_base_url: value || null }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not save settings");
      setMessage("Settings saved");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not save settings");
    } finally {
      setPending(false);
    }
  }

  return (
    <Card className="p-5">
      <SectionTitle>Runtime settings</SectionTitle>
      <form onSubmit={save} className="mt-3 space-y-3">
        <div>
          <label htmlFor="artex" className="mb-1 block text-xs font-medium text-muted">
            ARTEX base URL
          </label>
          <input
            id="artex"
            value={value}
            onChange={(event) => setValue(event.target.value)}
            placeholder="http://localhost:8787"
            className={inputClass}
          />
          <p className="mt-1 text-[11px] text-muted">
            Used to build deep links from imported ARTEX findings back to the ARTEX finding detail page.
          </p>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-muted">Public base URL</label>
          <input value={publicBaseUrl} readOnly className={`${inputClass} bg-canvas text-muted`} />
          <p className="mt-1 text-[11px] text-muted">
            Set with <code className="rounded bg-canvas px-1">PUBLIC_BASE_URL</code>. Used in agent prompts and run links.
          </p>
        </div>
        <Button type="submit" variant="primary" size="sm" disabled={pending}>
          {pending ? <Loader2 size={14} className="animate-spin" /> : null}
          Save settings
        </Button>
        {message ? <p className="text-xs text-success">{message}</p> : null}
        {error ? <p className="text-xs text-critical">{error}</p> : null}
      </form>
    </Card>
  );
}
