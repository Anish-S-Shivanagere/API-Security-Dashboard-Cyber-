-- Monitor database. Stores everything the dashboard shows.

CREATE TABLE events (
  id SERIAL PRIMARY KEY,
  ts TIMESTAMP NOT NULL DEFAULT now(),
  version TEXT,
  ip TEXT,
  method TEXT,
  path TEXT,
  query TEXT,
  body TEXT,
  status INTEGER,
  app_user TEXT,
  role TEXT,
  ms INTEGER
);
CREATE INDEX idx_events_ip_path_ts ON events (ip, path, ts);

CREATE TABLE alerts (
  id SERIAL PRIMARY KEY,
  ts TIMESTAMP NOT NULL DEFAULT now(),
  rule TEXT NOT NULL,
  severity TEXT NOT NULL,
  version TEXT,
  ip TEXT,
  app_user TEXT,
  detail TEXT
);

CREATE TABLE scan_results (
  id SERIAL PRIMARY KEY,
  ts TIMESTAMP NOT NULL DEFAULT now(),
  version TEXT NOT NULL,
  score INTEGER NOT NULL,
  grade TEXT NOT NULL,
  results JSONB NOT NULL
);

-- Findings from real tools: Burp Suite (logged manually), Hydra (parsed output),
-- OWASP ZAP (parsed JSON report).
CREATE TABLE external_reports (
  id SERIAL PRIMARY KEY,
  ts TIMESTAMP NOT NULL DEFAULT now(),
  tool TEXT NOT NULL,
  severity TEXT NOT NULL,
  title TEXT NOT NULL,
  endpoint TEXT,
  evidence TEXT
);
