"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2 } from "lucide-react";
import { Button } from "@/components/ui";

export function ClusterPlansButton({ clusterId }: { clusterId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function draft() {
    setPending(true);
    setError(null);
    setMessage(null);
    try {
      const response = await fetch(`/api/v1/clusters/${clusterId}/plans`, { method: "POST" });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not draft plans");
      setMessage(`Created ${payload.created.length} plans; skipped ${payload.skipped.length} that already had plans.`);
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not draft plans");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <Button type="button" size="sm" variant="primary" disabled={pending} onClick={draft}>
        {pending ? <Loader2 size={13} className="animate-spin" /> : null}
        Draft plans for members
      </Button>
      {message ? <span className="text-xs text-success">{message}</span> : null}
      {error ? <span className="text-xs text-critical">{error}</span> : null}
    </div>
  );
}
