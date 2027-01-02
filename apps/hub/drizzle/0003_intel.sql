CREATE TABLE IF NOT EXISTS intel_indicators (
  identifier_type text NOT NULL CHECK (identifier_type IN ('cve','ghsa','osv','other')),
  identifier text NOT NULL,
  source text NOT NULL CHECK (source IN ('kev','epss','osv','nvd','other')),
  data jsonb NOT NULL,
  as_of_date date,
  fetched_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (identifier_type, identifier, source)
);
CREATE INDEX IF NOT EXISTS intel_indicators_identifier_idx ON intel_indicators (identifier);

CREATE TABLE IF NOT EXISTS intel_syncs (
  source text PRIMARY KEY,
  last_success_at timestamptz NOT NULL,
  as_of_date date,
  record_count integer NOT NULL DEFAULT 0,
  last_error text,
  updated_at timestamptz NOT NULL DEFAULT now()
);
