-- Four separate areas. The agent can read the first three and never sees the fourth.
CREATE SCHEMA landing;     -- raw messages exactly as the scanners sent them
CREATE SCHEMA logistics;   -- clean business tables
CREATE SCHEMA ops;         -- logs, job history, settings, changes, lineage
CREATE SCHEMA sim;         -- the demo's private switches; the agent cannot open this

CREATE TABLE logistics.hubs (code text PRIMARY KEY, city text);
INSERT INTO logistics.hubs VALUES
  ('MEM','Memphis'), ('IND','Indianapolis'), ('DEL','Delhi'), ('BOM','Mumbai'), ('DXB','Dubai');

CREATE TABLE logistics.shipments (
  tracking_id text PRIMARY KEY, origin text, destination text,
  receiver_phone text, created_at timestamptz DEFAULT now(), promised_at timestamptz);

-- Raw arrivals: whatever the hub sent, untouched, plus the time it reached us.
CREATE TABLE landing.scan_feed (
  id bigserial PRIMARY KEY, received_at timestamptz DEFAULT now(), payload jsonb);
CREATE INDEX ON landing.scan_feed (received_at);

CREATE TABLE logistics.package_scans (
  scan_id bigint PRIMARY KEY, tracking_id text, hub text, event text,
  scanned_at timestamptz, loaded_at timestamptz DEFAULT now());
CREATE INDEX ON logistics.package_scans (loaded_at);

CREATE TABLE logistics.shipment_eta (
  tracking_id text PRIMARY KEY, last_hub text, eta timestamptz, updated_at timestamptz);

CREATE TABLE logistics.hub_metrics (
  ts timestamptz DEFAULT now(), hub text, scans_last_minute int, late_percent numeric);
CREATE INDEX ON logistics.hub_metrics (ts);

CREATE TABLE ops.logs (
  id bigserial PRIMARY KEY, ts timestamptz DEFAULT now(), job text, level text, message text);
CREATE INDEX ON ops.logs (ts);

CREATE TABLE ops.job_runs (
  id bigserial PRIMARY KEY, job text, started_at timestamptz, finished_at timestamptz,
  status text, rows_in int, rows_out int, error text);
CREATE INDEX ON ops.job_runs (started_at);

CREATE TABLE ops.watermarks (job text PRIMARY KEY, last_id bigint);
INSERT INTO ops.watermarks VALUES ('ingest_scans', 0);

CREATE TABLE ops.config (key text PRIMARY KEY, value text);
INSERT INTO ops.config VALUES ('ingest.batch_size','500'), ('eta.hours_per_leg','20');

-- Filled in automatically by the two triggers in 02_roles.sh. Nobody has to remember to write here.
CREATE TABLE ops.changes (ts timestamptz DEFAULT now(), actor text, what text);
INSERT INTO ops.changes (actor, what) VALUES ('web-team', 'dashboard colours updated');

CREATE TABLE ops.lineage (component text, reads_from text);
INSERT INTO ops.lineage VALUES
  ('hub_dashboard','logistics.hub_metrics'),
  ('logistics.hub_metrics','job:publish_metrics'),
  ('job:publish_metrics','logistics.package_scans'), ('job:publish_metrics','logistics.shipment_eta'),
  ('logistics.shipment_eta','job:build_eta'),
  ('job:build_eta','logistics.package_scans'),
  ('logistics.package_scans','job:ingest_scans'),
  ('job:ingest_scans','landing.scan_feed'), ('landing.scan_feed','hub scanners');

CREATE TABLE ops.past_incidents (happened_on date, summary text, cause text);
INSERT INTO ops.past_incidents VALUES
  ('2026-10-14','ETAs stopped updating for 40 minutes','database disk was full'),
  ('2026-11-27','All hubs showed low volume','public holiday, not a fault');

CREATE TABLE sim.switches (name text PRIMARY KEY, active boolean DEFAULT false);
INSERT INTO sim.switches VALUES ('rename_field'), ('wrong_clock');
