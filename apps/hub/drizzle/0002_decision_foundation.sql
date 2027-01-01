ALTER TABLE findings DROP CONSTRAINT IF EXISTS findings_severity_check;
ALTER TABLE findings ADD CONSTRAINT findings_severity_check CHECK (severity IN ('critical','high','medium','low','info','unscored'));

ALTER TABLE targets ADD COLUMN IF NOT EXISTS criticality text NOT NULL DEFAULT 'unknown'
  CHECK (criticality IN ('critical','high','medium','low','unknown'));
ALTER TABLE targets ADD COLUMN IF NOT EXISTS owner text;
ALTER TABLE targets ADD COLUMN IF NOT EXISTS environment text NOT NULL DEFAULT 'unknown'
  CHECK (environment IN ('prod','staging','dev','test','unknown'));

CREATE TABLE IF NOT EXISTS vulnerabilities (
  id uuid PRIMARY KEY,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  campaign_id uuid NOT NULL REFERENCES campaigns(id) ON DELETE RESTRICT,
  identity_hash text NOT NULL,
  identity_version integer NOT NULL DEFAULT 1,
  title text NOT NULL,
  summary text,
  primary_cwe text,
  cwe text[] NOT NULL DEFAULT '{}',
  location jsonb,
  subject_key text,
  merged_into_id uuid REFERENCES vulnerabilities(id) ON DELETE SET NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (target_id, campaign_id, identity_hash)
);
CREATE INDEX IF NOT EXISTS vulnerabilities_scope_idx ON vulnerabilities (target_id, campaign_id);
CREATE INDEX IF NOT EXISTS vulnerabilities_cwe_idx ON vulnerabilities (primary_cwe);
CREATE INDEX IF NOT EXISTS vulnerabilities_merged_idx ON vulnerabilities (merged_into_id);

ALTER TABLE findings ADD COLUMN IF NOT EXISTS advisory_ids text[] NOT NULL DEFAULT '{}';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS rule_id text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS fix jsonb;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS identity_version integer NOT NULL DEFAULT 1;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS vulnerability_id uuid;

INSERT INTO vulnerabilities (id, target_id, campaign_id, identity_hash, identity_version, title, cwe, primary_cwe, location, created_at, updated_at)
SELECT gen_random_uuid(), f.target_id, f.campaign_id, f.identity_hash, f.identity_version, f.title, f.cwe, f.cwe[1], f.location, f.created_at, f.updated_at
FROM findings f
WHERE NOT EXISTS (
  SELECT 1 FROM vulnerabilities v
  WHERE v.target_id = f.target_id AND v.campaign_id = f.campaign_id AND v.identity_hash = f.identity_hash
);

UPDATE findings f
SET vulnerability_id = v.id
FROM vulnerabilities v
WHERE f.vulnerability_id IS NULL
  AND v.target_id = f.target_id
  AND v.campaign_id = f.campaign_id
  AND v.identity_hash = f.identity_hash;

ALTER TABLE findings ALTER COLUMN vulnerability_id SET NOT NULL;
ALTER TABLE findings
  ADD CONSTRAINT findings_vulnerability_fk FOREIGN KEY (vulnerability_id) REFERENCES vulnerabilities(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS findings_vulnerability_idx ON findings (vulnerability_id);

CREATE TABLE IF NOT EXISTS decision_packets (
  vulnerability_id uuid PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  policy_id text NOT NULL,
  policy_version integer NOT NULL,
  lane text NOT NULL CHECK (lane IN ('act_now','fix_now','verify','validate','plan','monitor','accept')),
  rank_score double precision NOT NULL DEFAULT 0,
  matched_rule text NOT NULL,
  factors jsonb NOT NULL,
  lifecycle text NOT NULL CHECK (lifecycle IN ('active','verify','done','accepted')),
  confidence text NOT NULL CHECK (confidence IN ('high','medium','low','unknown')),
  owner text,
  due_at timestamptz,
  recommended_action jsonb NOT NULL,
  explanation jsonb NOT NULL DEFAULT '[]'::jsonb,
  computed_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS decision_packets_lane_idx ON decision_packets (lane, rank_score DESC);
CREATE INDEX IF NOT EXISTS decision_packets_owner_idx ON decision_packets (owner);
CREATE INDEX IF NOT EXISTS decision_packets_due_idx ON decision_packets (due_at);
