CREATE TABLE IF NOT EXISTS vulnerability_context (
  vulnerability_id uuid PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  exposure text NOT NULL DEFAULT 'unknown' CHECK (exposure IN ('internet','authenticated','internal','privileged','unknown')),
  environment text CHECK (environment IN ('prod','staging','dev','test','unknown')),
  reachability text NOT NULL DEFAULT 'unknown' CHECK (reachability IN ('reachable','unreachable','unknown')),
  dependency_scope text NOT NULL DEFAULT 'unknown' CHECK (dependency_scope IN ('runtime','dev','test','unknown')),
  method text NOT NULL DEFAULT 'manual' CHECK (method IN ('manual','import','lockfile','call_graph','runtime_agent','tool','other')),
  source text NOT NULL DEFAULT 'manual',
  confidence text NOT NULL DEFAULT 'unknown' CHECK (confidence IN ('high','medium','low','unknown')),
  coverage jsonb,
  note text,
  updated_by_type text,
  updated_by_id text,
  updated_by_label text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS remediation_plans (
  id uuid PRIMARY KEY,
  vulnerability_id uuid NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
  finding_id uuid REFERENCES findings(id) ON DELETE SET NULL,
  target_id uuid NOT NULL REFERENCES targets(id) ON DELETE CASCADE,
  action_type text NOT NULL CHECK (action_type IN ('upgrade_dependency','patch_code','change_config','rotate_secret','compensating_control','investigate','other')),
  status text NOT NULL DEFAULT 'proposed' CHECK (status IN ('proposed','accepted','in_progress','completed','rejected')),
  summary text NOT NULL,
  action jsonb NOT NULL,
  validation jsonb,
  rollback jsonb,
  estimated_effort text NOT NULL DEFAULT 'unknown' CHECK (estimated_effort IN ('trivial','small','medium','large','unknown')),
  breaking_risk text NOT NULL DEFAULT 'unknown' CHECK (breaking_risk IN ('low','medium','high','unknown')),
  owner text,
  actual_effort_minutes integer,
  created_by_type text,
  created_by_id text,
  created_by_label text,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS remediation_plans_vuln_idx ON remediation_plans (vulnerability_id);
CREATE INDEX IF NOT EXISTS remediation_plans_status_idx ON remediation_plans (status);
