"use client";

import { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Loader2, Plus } from "lucide-react";
import { Button, inputClass } from "@/components/ui";

export function ClusterPanel({
  vulnerabilityId,
  targetSlug,
  campaignSlug,
  clusters,
}: {
  vulnerabilityId: string;
  targetSlug: string;
  campaignSlug: string;
  clusters: Array<{ id: string; title: string; owner: string | null; weakness_cwe: string | null }>;
}) {
  const router = useRouter();
  const [title, setTitle] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function createAndAdd() {
    setPending(true);
    setError(null);
    try {
      const createResponse = await fetch("/api/v1/clusters", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ target: targetSlug, campaign: campaignSlug, title: title.trim() }),
      });
      const created = await createResponse.json().catch(() => null);
      if (!createResponse.ok) throw new Error(created?.error?.message ?? "Could not create cluster");
      const addResponse = await fetch(`/api/v1/clusters/${created.id}/vulnerabilities`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ vulnerability_ids: [vulnerabilityId] }),
      });
      const added = await addResponse.json().catch(() => null);
      if (!addResponse.ok) throw new Error(added?.error?.message ?? "Could not add vulnerability to cluster");
      setTitle("");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Request failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-3">
      {clusters.length ? (
        <div className="space-y-1.5">
          {clusters.map((cluster) => (
            <Link
              key={cluster.id}
              href={`/findings?view=queue`}
              className="block rounded-lg border border-line px-3 py-2 text-xs hover:border-line-strong"
              title={cluster.id}
            >
              <span className="font-medium text-ink">{cluster.title}</span>
              <span className="ml-2 text-muted">{cluster.weakness_cwe ?? ""}</span>
            </Link>
          ))}
        </div>
      ) : (
        <p className="text-xs text-faint">Not part of a root-cause cluster yet.</p>
      )}
      <div className="flex gap-2">
        <input
          value={title}
          onChange={(event) => setTitle(event.target.value)}
          placeholder="New cluster title"
          className={inputClass}
        />
        <Button type="button" size="sm" disabled={pending || !title.trim()} onClick={createAndAdd}>
          {pending ? <Loader2 size={13} className="animate-spin" /> : <Plus size={13} />}
          Create
        </Button>
      </div>
      {error ? <p className="text-xs text-critical">{error}</p> : null}
    </div>
  );
}
