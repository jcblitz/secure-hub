CREATE TABLE IF NOT EXISTS feedback_events (
  id uuid PRIMARY KEY,
  vulnerability_id uuid REFERENCES vulnerabilities(id) ON DELETE SET NULL,
  finding_id uuid REFERENCES findings(id) ON DELETE SET NULL,
  kind text NOT NULL,
  actor_type text NOT NULL CHECK (actor_type IN ('user','token','system')),
  actor_id text,
  actor_label text,
  payload jsonb NOT NULL DEFAULT '{}'::jsonb,
  dedupe_key text UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS feedback_vuln_idx ON feedback_events (vulnerability_id, created_at DESC);
CREATE INDEX IF NOT EXISTS feedback_finding_idx ON feedback_events (finding_id);
CREATE INDEX IF NOT EXISTS feedback_kind_idx ON feedback_events (kind, created_at DESC);

CREATE TABLE IF NOT EXISTS decision_packet_history (
  id uuid PRIMARY KEY,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  policy_id text NOT NULL,
  policy_version integer NOT NULL,
  lane text NOT NULL,
  rank_score double precision NOT NULL,
  factors jsonb NOT NULL,
  lifecycle text NOT NULL,
  confidence text NOT NULL,
  computed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS packet_history_vuln_idx ON decision_packet_history (vulnerability_id, computed_at DESC);
CREATE INDEX IF NOT EXISTS packet_history_policy_idx ON decision_packet_history (policy_version, computed_at);

CREATE TABLE IF NOT EXISTS root_cause_clusters (
  id uuid PRIMARY KEY,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  title text NOT NULL,
  weakness_cwe text,
  owner text,
  created_by_type text,
  created_by_id text,
  created_by_label text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS root_cause_clusters_scope_idx ON root_cause_clusters (target_id, campaign_id);

CREATE TABLE IF NOT EXISTS root_cause_cluster_vulnerabilities (
  cluster_id uuid NOT NULL REFERENCES root_cause_clusters(id) ON DELETE CASCADE,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  added_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cluster_id, vulnerability_id)
);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_accepted_until timestamptz;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_accepted_reason text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS risk_accepted_by text;
