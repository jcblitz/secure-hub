"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";
import { Check, Copy, Loader2, Plus, Trash2 } from "lucide-react";
import { Button, Card, SectionTitle, inputClass } from "@/components/ui";

interface TokenRow {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  createdAt: string;
  lastUsedAt: string | null;
  revokedAt: string | null;
}

const SCOPES = ["read", "ingest", "write"] as const;

export function TokenManager({ tokens }: { tokens: TokenRow[] }) {
  const router = useRouter();
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>([...SCOPES]);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [created, setCreated] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [revoking, setRevoking] = useState<string | null>(null);

  async function create(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setPending(true);
    setError(null);
    setCreated(null);
    try {
      const response = await fetch("/api/v1/tokens", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ name, scopes }),
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not create token");
      setCreated(payload.token as string);
      setName("");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not create token");
    } finally {
      setPending(false);
    }
  }

  async function revoke(id: string) {
    setRevoking(id);
    setError(null);
    try {
      const response = await fetch(`/api/v1/tokens/${id}`, { method: "DELETE" });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.error?.message ?? "Could not revoke token");
      router.refresh();
    } catch (caught) {
      setError(caught instanceof Error ? caught.message : "Could not revoke token");
    } finally {
      setRevoking(null);
    }
  }

  function toggleScope(scope: string) {
    setScopes((current) =>
      current.includes(scope) ? current.filter((entry) => entry !== scope) : [...current, scope],
    );
  }

  return (
    <Card className="p-5">
      <SectionTitle>API tokens</SectionTitle>
      <p className="mt-1 text-xs text-muted">
        Tokens authenticate the CLI, CI jobs and agents. The value is shown once; only a hash is stored.
      </p>

      <form onSubmit={create} className="mt-4 flex flex-col gap-2 sm:flex-row sm:items-center">
        <input
          required
          value={name}
          onChange={(event) => setName(event.target.value)}
          placeholder="token name (e.g. ci-billing-api)"
          className={inputClass}
        />
        <div className="flex items-center gap-3 px-1">
          {SCOPES.map((scope) => (
            <label key={scope} className="flex items-center gap-1.5 text-xs text-muted">
              <input
                type="checkbox"
                checked={scopes.includes(scope)}
                onChange={() => toggleScope(scope)}
                className="accent-[var(--color-accent)]"
              />
              {scope}
            </label>
          ))}
        </div>
        <Button type="submit" variant="primary" disabled={pending || scopes.length === 0}>
          {pending ? <Loader2 size={14} className="animate-spin" /> : <Plus size={14} />}
          Create token
        </Button>
      </form>

      {created ? (
        <div className="mt-3 rounded-lg border border-success/25 bg-success-soft p-3">
          <p className="text-xs font-semibold text-success">Copy this token now. It will not be shown again.</p>
          <div className="mt-2 flex items-center gap-2">
            <code className="min-w-0 flex-1 break-all rounded bg-white px-2 py-1.5 font-mono text-[11px] text-ink ring-1 ring-line">
              {created}
            </code>
            <Button
              type="button"
              size="sm"
              variant="secondary"
              onClick={async () => {
                await navigator.clipboard.writeText(created);
                setCopied(true);
                window.setTimeout(() => setCopied(false), 2000);
              }}
            >
              {copied ? <Check size={13} /> : <Copy size={13} />}
              {copied ? "Copied" : "Copy"}
            </Button>
          </div>
        </div>
      ) : null}

      <div className="mt-4 divide-y divide-line">
        {tokens.length ? (
          tokens.map((token) => (
            <div key={token.id} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
              <div className="min-w-0">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-medium">{token.name}</span>
                  <code className="rounded bg-canvas px-1.5 py-0.5 text-[10px] text-muted">{token.prefix}…</code>
                  {token.revokedAt ? <span className="text-[10px] font-medium text-critical">revoked</span> : null}
                </div>
                <p className="text-[11px] text-muted">
                  {token.scopes.join(", ")} · created {new Date(token.createdAt).toLocaleDateString()}
                  {token.lastUsedAt ? ` · last used ${new Date(token.lastUsedAt).toLocaleDateString()}` : " · never used"}
                </p>
              </div>
              {!token.revokedAt ? (
                <button
                  type="button"
                  onClick={() => void revoke(token.id)}
                  disabled={revoking === token.id}
                  className="inline-flex items-center gap-1 text-xs text-muted hover:text-critical disabled:opacity-50"
                >
                  {revoking === token.id ? <Loader2 size={12} className="animate-spin" /> : <Trash2 size={12} />}
                  Revoke
                </button>
              ) : null}
            </div>
          ))
        ) : (
          <p className="py-2 text-xs text-faint">No tokens yet.</p>
        )}
      </div>
      {error ? <p className="mt-2 text-xs text-critical">{error}</p> : null}
    </Card>
  );
}
