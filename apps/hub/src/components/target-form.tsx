"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Loader2, Plus } from "lucide-react";
import { Button, inputClass, selectClass } from "@/components/ui";

export function TargetForm() {
  const router = useRouter();
  const [slug, setSlug] = useState("");
  const [name, setName] = useState("");
  const [kind, setKind] = useState("repo");
  const [externalRef, setExternalRef] = useState("");
  const [labels, setLabels] = useState("");
  const [criticality, setCriticality] = useState("unknown");
  const [owner, setOwner] = useState("");
  const [environment, setEnvironment] = useState("unknown");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    try {
      const response = await fetch("/api/v1/targets", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          slug,
          name: name || slug,
          kind,
          external_ref: externalRef || undefined,
          criticality,
          owner: owner || undefined,
          environment,
          labels: labels
            .split(",")
            .map((label) => label.trim())
            .filter(Boolean),
        }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not create target");
      setSlug("");
      setName("");
      setExternalRef("");
      setLabels("");
      setCriticality("unknown");
      setOwner("");
      setEnvironment("unknown");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not create target");
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid gap-2 sm:grid-cols-2 xl:grid-cols-4">
      <input
        required
        value={slug}
        onChange={(event) => setSlug(event.target.value)}
        placeholder="slug (e.g. shop.acme.com)"
        className={inputClass}
      />
      <input
        value={name}
        onChange={(event) => setName(event.target.value)}
        placeholder="Display name"
        className={inputClass}
      />
      <select value={kind} onChange={(event) => setKind(event.target.value)} className={selectClass}>
        {["repo", "web", "api", "host", "network", "mobile", "other"].map((value) => (
          <option key={value} value={value}>
            {value}
          </option>
        ))}
      </select>
      <input
        value={externalRef}
        onChange={(event) => setExternalRef(event.target.value)}
        placeholder="Repo URL / base URL"
        className={inputClass}
      />
      <select value={criticality} onChange={(event) => setCriticality(event.target.value)} className={selectClass}>
        {["unknown", "low", "medium", "high", "critical"].map((value) => (
          <option key={value} value={value}>criticality: {value}</option>
        ))}
      </select>
      <select value={environment} onChange={(event) => setEnvironment(event.target.value)} className={selectClass}>
        {["unknown", "prod", "staging", "dev", "test"].map((value) => (
          <option key={value} value={value}>environment: {value}</option>
        ))}
      </select>
      <input
        value={owner}
        onChange={(event) => setOwner(event.target.value)}
        placeholder="Owner / team"
        className={inputClass}
      />
      <div className="flex gap-2">
        <input
          value={labels}
          onChange={(event) => setLabels(event.target.value)}
          placeholder="labels (owner:x, project:y)"
          className={inputClass}
        />
        <Button type="submit" variant="primary" disabled={pending} className="shrink-0">
          {pending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
          Add
        </Button>
      </div>
      {error ? <p className="text-xs text-critical sm:col-span-2 xl:col-span-4">{error}</p> : null}
    </form>
  );
}
