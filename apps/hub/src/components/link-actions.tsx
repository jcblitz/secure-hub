"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Check, Loader2, X } from "lucide-react";
import { Button } from "@/components/ui";

export function LinkActions({ findingId, linkId }: { findingId: string; linkId: string }) {
  const router = useRouter();
  const [pending, setPending] = useState<"accept" | "dismiss" | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function decide(decision: "accept" | "dismiss") {
    setPending(decision);
    setError(null);
    try {
      const response = await fetch(`/api/v1/findings/${findingId}/links/${linkId}/decision`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decision }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Request failed");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Request failed");
    } finally {
      setPending(null);
    }
  }

  return (
    <div className="flex items-center gap-1.5">
      <Button type="button" size="sm" variant="secondary" disabled={pending !== null} onClick={() => decide("accept")}>
        {pending === "accept" ? <Loader2 size={12} className="animate-spin" /> : <Check size={12} />}
        Accept
      </Button>
      <Button type="button" size="sm" variant="ghost" disabled={pending !== null} onClick={() => decide("dismiss")}>
        {pending === "dismiss" ? <Loader2 size={12} className="animate-spin" /> : <X size={12} />}
        Dismiss
      </Button>
      {error ? <span className="text-[11px] text-critical">{error}</span> : null}
    </div>
  );
}
