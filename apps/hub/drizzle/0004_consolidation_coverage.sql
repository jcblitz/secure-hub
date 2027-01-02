ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_vulnerability_fk;
ALTER TABLE findings
  ADD CONSTRAINT findings_vulnerability_fk FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE;

CREATE TABLE IF NOT EXISTS vulnerability_aliases (
  id uuid PRIMARY KEY,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  tool text NOT NULL,
  alias_key text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (target_id, campaign_id, tool, alias_key)
);
CREATE INDEX IF NOT EXISTS vulnerability_aliases_vuln_idx ON vulnerability_aliases (vulnerability_id);

CREATE TABLE IF NOT EXISTS vulnerability_events (
  id uuid PRIMARY KEY,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  kind text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('user','token','system')),
  actor_id text,
  actor_label text,
  note text,
  metadata jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS vulnerability_events_vuln_idx ON vulnerability_events (vulnerability_id, created_at DESC);

CREATE TABLE IF NOT EXISTS run_coverage (
  run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  subject_kind text NOT NULL CHECK (subject_kind IN ('file','package','url','asset','host','endpoint','repository','other')),
  subject_key text NOT NULL,
  match_mode text NOT NULL DEFAULT 'exact' CHECK (match_mode IN ('exact','prefix')),
  source text NOT NULL DEFAULT 'declared' CHECK (source IN ('declared','inferred','unknown')),
  label text,
  metadata jsonb,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (run_id, subject_kind, subject_key, match_mode)
);
CREATE INDEX IF NOT EXISTS run_coverage_subject_idx ON run_coverage (subject_kind, subject_key);

ALTER TABLE runs ADD COLUMN IF NOT EXISTS coverage jsonb;
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS coverage_ok boolean;
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS force boolean NOT NULL DEFAULT false;
ALTER TABLE finding_verifications ADD COLUMN IF NOT EXISTS reason text;
