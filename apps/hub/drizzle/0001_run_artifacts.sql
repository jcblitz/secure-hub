CREATE TABLE IF NOT EXISTS run_artifacts (
  id uuid PRIMARY KEY,
  run_id uuid NOT NULL REFERENCES runs(id) ON DELETE CASCADE,
  filename text NOT NULL,
  content_type text NOT NULL DEFAULT 'text/plain; charset=utf-8',
  size integer NOT NULL,
  kind text NOT NULL DEFAULT 'other'
    CHECK (kind IN ('findings','sarif','report','baseline','coverage','other')),
  content text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS run_artifacts_run_idx ON run_artifacts (run_id, created_at);
