#!/bin/bash
# Two extra logins: one for the pipeline, one read-only login for anything that investigates.
set -e
psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" \
     -v pipeline_pw="$PIPELINE_PASSWORD" -v agent_pw="$AGENT_PASSWORD" <<'SQL'
-- The pipeline may write, but only to the tables it owns.
CREATE ROLE pipeline LOGIN PASSWORD :'pipeline_pw';
GRANT USAGE ON SCHEMA landing, logistics, ops TO pipeline;
GRANT SELECT ON ALL TABLES IN SCHEMA landing, logistics, ops TO pipeline;
GRANT INSERT, UPDATE ON logistics.package_scans, logistics.shipment_eta, logistics.hub_metrics,
                        ops.logs, ops.job_runs, ops.watermarks TO pipeline;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA ops TO pipeline;

-- The investigating account. It may read three schemas and nothing else, ever.
REVOKE TEMP ON DATABASE logistics FROM PUBLIC;
CREATE ROLE agent_ro LOGIN PASSWORD :'agent_pw';
GRANT USAGE ON SCHEMA landing, logistics, ops TO agent_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA landing, logistics, ops TO agent_ro;
ALTER ROLE agent_ro SET default_transaction_read_only = on;   -- writes are refused by the server
ALTER ROLE agent_ro SET statement_timeout = '5s';             -- no query of ours runs longer
ALTER ROLE agent_ro SET lock_timeout = '1s';                  -- never queue behind someone else
ALTER ROLE agent_ro SET idle_in_transaction_session_timeout = '5s';  -- never hold a snapshot open

-- Write down every settings change automatically, whoever makes it.
CREATE FUNCTION ops.note_config() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO ops.changes (actor, what)
  VALUES (current_user, format('config %s changed from %s to %s', NEW.key, OLD.value, NEW.value));
  RETURN NEW;
END $$;
CREATE TRIGGER config_changed AFTER UPDATE ON ops.config
  FOR EACH ROW WHEN (OLD.value IS DISTINCT FROM NEW.value) EXECUTE FUNCTION ops.note_config();

-- Write down every permission and table change automatically, whoever makes it.
CREATE FUNCTION ops.note_ddl() RETURNS event_trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO ops.changes (actor, what) VALUES (current_user, current_query());
END $$;
CREATE EVENT TRIGGER ddl_changed ON ddl_command_end
  WHEN TAG IN ('GRANT','REVOKE','ALTER TABLE') EXECUTE FUNCTION ops.note_ddl();
SQL
