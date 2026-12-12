"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Plus } from "lucide-react";
import { Button, inputClass } from "@/components/ui";

export function CampaignForm() {
  const router = useRouter();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const response = await fetch("/api/v1/campaigns", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ slug, name: name || slug, description: description || undefined }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not create campaign");
      setSlug("");
      setName("");
      setDescription("");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not create campaign");
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-2 sm:grid-cols-4">
      <input
        required
        value={slug}
        onChange={(event) => setSlug(event.target.value)}
        placeholder="experiment/jwt-hardening"
        className={inputClass}
      />
      <input
        value={name}
        onChange={(event) => setName(event.target.value)}
        placeholder="Display name"
        className={inputClass}
      />
      <input
        value={description}
        onChange={(event) => setDescription(event.target.value)}
        placeholder="Description"
        className={inputClass}
      />
      <Button type="submit" variant="primary" disabled={pending}>
        {pending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
        Create campaign
      </Button>
      {error ? <p className="text-xs text-critical sm:col-span-4">{error}</p> : null}
    </form>
  );
}
