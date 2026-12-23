"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { CheckCircle2, FileText, Loader2, UploadCloud, X } from "lucide-react";
import { Button, Card, SectionTitle, inputClass, selectClass } from "@/components/ui";
import { formatBytes } from "@/lib/format";

const ACCEPT = ".json,.sarif,.md,.markdown,.txt";
const ALLOWED = /\.(json|sarif|md|markdown|txt)$/i;

interface ImportResult {
  runId: string;
  primaryFilename: string;
  counts: {
    created: number;
    updated: number;
    unchanged: number;
    notDetected: number;
    reopened: number;
    linksSuggested: number;
  };
  artifacts: Array<{ id: string; filename: string; kind: string; size: number }>;
}

export function ImportFindings({
  targetSlug,
  campaigns,
  defaultCampaign,
}: {
  targetSlug: string;
  campaigns: Array<{ slug: string; name: string; isDefault: boolean }>;
  defaultCampaign: string;
}) {
  const router = useRouter();
  const inputRef = useRef<HTMLInputElement>(null);
  const initialCampaign = campaigns.some((entry) => entry.slug === defaultCampaign)
    ? defaultCampaign
    : campaigns[0]?.slug ?? "main";
  const [files, setFiles] = useState<File[]>([]);
  const [campaign, setCampaign] = useState(initialCampaign);
  const [sourceRef, setSourceRef] = useState("");
  const [partial, setPartial] = useState(false);
  const [dragging, setDragging] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ImportResult | null>(null);

  function addFiles(incoming: File[]) {
    const accepted = incoming.filter((file) => ALLOWED.test(file.name));
    const rejected = incoming.filter((file) => !ALLOWED.test(file.name));
    if (rejected.length) {
      setError(`Skipped unsupported file(s): ${rejected.map((file) => file.name).join(", ")}`);
    } else {
      setError(null);
    }
    setFiles((current) => {
      const seen = new Set(current.map((file) => `${file.name}:${file.size}:${file.lastModified}`));
      return [
        ...current,
        ...accepted.filter((file) => !seen.has(`${file.name}:${file.size}:${file.lastModified}`)),
      ];
    });
  }

  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!files.length) {
      setError("Select at least one file");
      return;
    }
    setPending(true);
    setError(null);
    setResult(null);
    try {
      const form = new FormData();
      form.set("campaign", campaign);
      form.set("source_ref", sourceRef);
      form.set("partial", partial ? "true" : "false");
      for (const file of files) form.append("files", file, file.name);

      const response = await fetch(`/api/v1/targets/${encodeURIComponent(targetSlug)}/import`, {
        method: "POST",
        body: form,
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(payload?.error?.message ?? "Import failed");
      }
      setResult(payload as ImportResult);
      setFiles([]);
      setSourceRef("");
      if (inputRef.current) inputRef.current.value = "";
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Import failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <Card className="p-4">
      <div className="flex items-center justify-between">
        <SectionTitle>Import findings</SectionTitle>
        <UploadCloud size={15} className="text-faint" />
      </div>
      <p className="mt-1.5 text-xs leading-5 text-muted">
        Upload <code className="rounded bg-canvas px-1">findings.json</code> from security-audit-skill, or a
        SARIF, ARTEX, Aikido or Trivy JSON report. Reports, SARIF, baseline and coverage files are attached
        to the run as artifacts.
      </p>

      <form onSubmit={submit} className="mt-3 space-y-2.5">
        <div
          onDragOver={(event) => {
            event.preventDefault();
            setDragging(true);
          }}
          onDragLeave={() => setDragging(false)}
          onDrop={(event) => {
            event.preventDefault();
            setDragging(false);
            addFiles(Array.from(event.dataTransfer.files));
          }}
          className={`rounded-lg border border-dashed px-3 py-4 text-center transition-colors ${
            dragging ? "border-accent bg-accent-soft/40" : "border-line-strong bg-canvas/40"
          }`}
        >
          <input
            ref={inputRef}
            type="file"
            multiple
            accept={ACCEPT}
            className="hidden"
            onChange={(event) => {
              addFiles(Array.from(event.target.files ?? []));
              event.target.value = "";
            }}
          />
          <button
            type="button"
            onClick={() => inputRef.current?.click()}
            className="inline-flex items-center gap-1.5 text-xs font-medium text-accent hover:underline"
          >
            <UploadCloud size={14} /> Choose files or drop them here
          </button>
          <p className="mt-1 text-[10px] text-faint">JSON, SARIF, Markdown or text · up to 10 MB each</p>
        </div>

        {files.length ? (
          <ul className="space-y-1">
            {files.map((file, index) => (
              <li
                key={`${file.name}:${index}`}
                className="flex items-center justify-between gap-2 rounded-md bg-canvas px-2 py-1.5 text-[11px]"
              >
                <span className="flex min-w-0 items-center gap-1.5">
                  <FileText size={12} className="shrink-0 text-faint" />
                  <span className="truncate">{file.name}</span>
                  <span className="shrink-0 text-faint">{formatBytes(file.size)}</span>
                </span>
                <button
                  type="button"
                  aria-label={`Remove ${file.name}`}
                  onClick={() => setFiles((current) => current.filter((_, i) => i !== index))}
                  className="text-faint hover:text-critical"
                >
                  <X size={12} />
                </button>
              </li>
            ))}
          </ul>
        ) : null}

        <div className="grid grid-cols-2 gap-2">
          <label className="text-[11px] text-muted">
            Campaign
            <select
              value={campaign}
              onChange={(event) => setCampaign(event.target.value)}
              className={`${selectClass} mt-1 w-full`}
            >
              {campaigns.map((entry) => (
                <option key={entry.slug} value={entry.slug}>
                  {entry.slug}
                </option>
              ))}
            </select>
          </label>
          <label className="text-[11px] text-muted">
            Source ref
            <input
              value={sourceRef}
              onChange={(event) => setSourceRef(event.target.value)}
              placeholder="git:abc1234"
              className={`${inputClass} mt-1`}
            />
          </label>
        </div>

        <label className="flex items-center gap-2 text-[11px] text-muted">
          <input
            type="checkbox"
            checked={partial}
            onChange={(event) => setPartial(event.target.checked)}
            className="accent-[var(--color-accent)]"
          />
          Mark run partial (skip not-detected reconciliation)
        </label>

        <Button type="submit" variant="primary" size="sm" disabled={pending || !files.length} className="w-full">
          {pending ? <Loader2 size={14} className="animate-spin" /> : <UploadCloud size={14} />}
          {pending ? "Importing…" : "Import findings"}
        </Button>
      </form>

      {result ? (
        <div className="mt-3 rounded-lg border border-success/25 bg-success-soft p-3 text-[11px] text-success">
          <p className="flex items-center gap-1.5 font-semibold">
            <CheckCircle2 size={13} /> Imported {result.primaryFilename}
          </p>
          <p className="mt-1 text-success/90">
            {result.counts.created} created · {result.counts.updated} updated · {result.counts.notDetected} not
            detected · {result.counts.reopened} reopened · {result.artifacts.length} artifact(s)
          </p>
          <a href={`/runs/${result.runId}`} className="mt-1.5 inline-block font-semibold underline">
            View run
          </a>
        </div>
      ) : null}

      {error ? (
        <p className="mt-2 rounded-md border border-critical/20 bg-critical-soft px-2 py-1.5 text-[11px] text-critical">
          {error}
        </p>
      ) : null}
    </Card>
  );
}
