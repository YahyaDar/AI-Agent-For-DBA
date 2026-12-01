-- scripts/setup.sql: Roles, databases, and grants for pgagent and Bluebox
\set ON_ERROR_STOP on

-- 1. CLUSTER-LEVEL ROLES
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bluebox_owner') THEN
    CREATE ROLE bluebox_owner LOGIN PASSWORD 'bluebox_owner_pw';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agent_ro') THEN
    CREATE ROLE agent_ro LOGIN PASSWORD 'agent_ro_pw';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agent_exec') THEN
    CREATE ROLE agent_exec LOGIN PASSWORD 'agent_exec_pw';
  END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agent_store') THEN
    CREATE ROLE agent_store LOGIN PASSWORD 'agent_store_pw';
  END IF;
END $$;

-- Role attributes & global grants
GRANT pg_monitor TO agent_ro;
ALTER ROLE agent_ro SET default_transaction_read_only = on;
ALTER ROLE agent_ro SET statement_timeout = '5s';

-- agent_exec: non-superuser, maintenance + process signaling + reading activity stats
ALTER ROLE agent_exec NOSUPERUSER NOCREATEDB NOCREATEROLE;
GRANT pg_maintain TO agent_exec;
GRANT pg_signal_backend TO agent_exec;
GRANT pg_read_all_stats TO agent_exec;

-- agent_store: non-superuser
ALTER ROLE agent_store NOSUPERUSER NOCREATEDB NOCREATEROLE;

-- Ensure database bluebox exists
SELECT 'CREATE DATABASE bluebox OWNER bluebox_owner'
WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'bluebox')\gexec

-- Database connection privileges
REVOKE CONNECT ON DATABASE bluebox FROM PUBLIC;
GRANT CONNECT ON DATABASE bluebox TO bluebox_owner, agent_ro, agent_exec;

REVOKE CONNECT ON DATABASE appdb FROM PUBLIC;
GRANT CONNECT ON DATABASE appdb TO agent_ro, agent_store;

-- 2. APPDB SETUP (agent store & audit log)
\c appdb

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS pgstattuple;

CREATE SCHEMA IF NOT EXISTS agent;
CREATE TABLE IF NOT EXISTS agent.audit (
  id           uuid PRIMARY KEY,
  ts           timestamptz NOT NULL,
  finding_type text NOT NULL,
  target       text NOT NULL,
  action_id    text,
  verdict      text NOT NULL,
  tier         text NOT NULL,
  status       text,
  record       jsonb NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_ts_idx ON agent.audit (ts DESC);

CREATE OR REPLACE FUNCTION agent.audit_immutable() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'agent.audit is append-only'; END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS audit_no_mod ON agent.audit;
CREATE TRIGGER audit_no_mod BEFORE UPDATE OR DELETE ON agent.audit
  FOR EACH ROW EXECUTE FUNCTION agent.audit_immutable();

-- Store role grants on audit table
GRANT USAGE ON SCHEMA agent TO agent_store;
GRANT INSERT, SELECT ON agent.audit TO agent_store;

-- RAG Knowledge Base (pgvector) & Incident Memory tables
CREATE TABLE IF NOT EXISTS agent.kb_chunks (
  id          uuid PRIMARY KEY,
  source_key  text NOT NULL UNIQUE,
  source_type text NOT NULL CHECK (source_type IN ('runbook', 'doc', 'adr')),
  title       text NOT NULL,
  content     text NOT NULL,
  topic_tags  text[] NOT NULL DEFAULT '{}',
  pg_version  text NOT NULL DEFAULT '17',
  metadata    jsonb NOT NULL DEFAULT '{}'::jsonb,
  embedding   vector(384) NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS kb_chunks_embedding_hnsw_idx
  ON agent.kb_chunks USING hnsw (embedding vector_cosine_ops);
CREATE INDEX IF NOT EXISTS kb_chunks_topic_tags_gin_idx
  ON agent.kb_chunks USING gin (topic_tags);
CREATE INDEX IF NOT EXISTS kb_chunks_source_type_idx
  ON agent.kb_chunks (source_type);

CREATE TABLE IF NOT EXISTS agent.incidents (
  id                uuid PRIMARY KEY,
  finding_id        uuid,
  finding_type      text NOT NULL,
  target            text NOT NULL,
  title             text NOT NULL,
  diagnosis_summary text NOT NULL,
  remediation       text NOT NULL,
  outcome           text CHECK (outcome IS NULL OR outcome IN ('resolved', 'false_positive')),
  confirmed         boolean NOT NULL DEFAULT false,
  confirmed_by      text,
  confirmed_at      timestamptz,
  topic_tags        text[] NOT NULL DEFAULT '{}',
  pg_version        text NOT NULL DEFAULT '17',
  metadata          jsonb NOT NULL DEFAULT '{}'::jsonb,
  embedding         vector(384) NOT NULL,
  created_at        timestamptz NOT NULL DEFAULT now(),
  CONSTRAINT incidents_confirmed_requires_outcome
    CHECK (NOT confirmed OR (outcome IS NOT NULL AND confirmed_by IS NOT NULL))
);
DROP INDEX IF EXISTS agent.incidents_embedding_hnsw_idx;
CREATE INDEX incidents_embedding_hnsw_idx
  ON agent.incidents USING hnsw (embedding vector_cosine_ops)
  WHERE confirmed = true AND outcome IS NOT NULL AND confirmed_by IS NOT NULL;
CREATE INDEX IF NOT EXISTS incidents_confirmed_idx
  ON agent.incidents (confirmed) WHERE confirmed = true;
CREATE INDEX IF NOT EXISTS incidents_finding_type_idx
  ON agent.incidents (finding_type);

GRANT SELECT, INSERT, UPDATE ON agent.kb_chunks TO agent_store;
GRANT SELECT, INSERT, UPDATE ON agent.incidents TO agent_store;

-- Advisory Copilot diagnosis trace log (append-only)
CREATE TABLE IF NOT EXISTS agent.diagnoses (
  id               uuid PRIMARY KEY,
  ts               timestamptz NOT NULL DEFAULT now(),
  finding_id       uuid,
  question         text NOT NULL,
  root_cause       text,
  confidence       double precision NOT NULL CHECK (confidence >= 0 AND confidence <= 1),
  samples_agreeing integer NOT NULL DEFAULT 0,
  samples_total    integer NOT NULL DEFAULT 0,
  critic_passed    boolean,
  fallback_used    boolean NOT NULL DEFAULT false,
  report           jsonb NOT NULL,
  live_snapshot    jsonb NOT NULL DEFAULT '{}'::jsonb,
  trace            jsonb NOT NULL DEFAULT '[]'::jsonb
);
CREATE INDEX IF NOT EXISTS diagnoses_ts_idx ON agent.diagnoses (ts DESC);
CREATE INDEX IF NOT EXISTS diagnoses_finding_id_idx ON agent.diagnoses (finding_id) WHERE finding_id IS NOT NULL;

CREATE OR REPLACE FUNCTION agent.diagnoses_immutable() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'agent.diagnoses is append-only'; END $$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS diagnoses_no_mod ON agent.diagnoses;
CREATE TRIGGER diagnoses_no_mod BEFORE UPDATE OR DELETE ON agent.diagnoses
  FOR EACH ROW EXECUTE FUNCTION agent.diagnoses_immutable();

GRANT INSERT, SELECT ON agent.diagnoses TO agent_store;

-- agent_ro does NOT need access to agent.audit (verified by pure/lab test suite)

-- 3. BLUEBOX SETUP
\c bluebox

CREATE EXTENSION IF NOT EXISTS postgis;
CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS pgstattuple;

-- bluebox_owner owns public schema and bluebox database
GRANT ALL ON SCHEMA public TO bluebox_owner;
GRANT ALL ON DATABASE bluebox TO bluebox_owner;

-- Allow agent_exec and agent_ro to resolve objects in schemas
GRANT USAGE ON SCHEMA public TO agent_exec, agent_ro;
-- Allow agent_ro to inspect pg_sequences.last_value (SELECT only; cannot advance or modify sequences)
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO agent_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE bluebox_owner IN SCHEMA public GRANT SELECT ON SEQUENCES TO agent_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE postgres IN SCHEMA public GRANT SELECT ON SEQUENCES TO agent_ro;

DO $$
DECLARE
  v_schema text;
BEGIN
  FOREACH v_schema IN ARRAY ARRAY['bluebox', 'staging', 'workload'] LOOP
    IF EXISTS (SELECT FROM information_schema.schemata WHERE schema_name = v_schema) THEN
      EXECUTE format('GRANT USAGE ON SCHEMA %I TO agent_exec, agent_ro', v_schema);
      EXECUTE format('GRANT SELECT ON ALL SEQUENCES IN SCHEMA %I TO agent_ro', v_schema);
      EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE bluebox_owner IN SCHEMA %I GRANT SELECT ON SEQUENCES TO agent_ro', v_schema);
    END IF;
  END LOOP;
END $$;

-- 4. LEAST-PRIVILEGE SECURITY DEFINER AUTOVACUUM TUNING WRAPPERS (ADR-0004)
CREATE OR REPLACE FUNCTION public.agent_set_autovacuum(
  schema_name text,
  table_name text,
  scale_factor numeric,
  threshold integer
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_relkind "char";
BEGIN
  IF schema_name IS NULL OR table_name IS NULL OR scale_factor IS NULL OR threshold IS NULL THEN
    RAISE EXCEPTION 'null argument not allowed' USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF schema_name !~ '^[A-Za-z_][A-Za-z0-9_]*$' OR length(schema_name) > 63 THEN
    RAISE EXCEPTION 'invalid schema identifier: %', schema_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF table_name !~ '^[A-Za-z_][A-Za-z0-9_]*$' OR length(table_name) > 63 THEN
    RAISE EXCEPTION 'invalid table identifier: %', table_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF schema_name IN ('pg_catalog', 'information_schema', 'pg_toast', 'agent') THEN
    RAISE EXCEPTION 'protected schema not allowed: %', schema_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF scale_factor < 0.001 OR scale_factor > 0.2 THEN
    RAISE EXCEPTION 'scale_factor out of bounds [0.001, 0.2]: %', scale_factor USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF threshold < 0 OR threshold > 10000 THEN
    RAISE EXCEPTION 'threshold out of bounds [0, 10000]: %', threshold USING ERRCODE = 'invalid_parameter_value';
  END IF;

  SELECT c.relkind INTO v_relkind
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = schema_name AND c.relname = table_name;

  IF v_relkind IS DISTINCT FROM 'r' THEN
    RAISE EXCEPTION 'target %.% is not an ordinary table', schema_name, table_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  EXECUTE format(
    'ALTER TABLE %I.%I SET (autovacuum_vacuum_scale_factor = %s, autovacuum_vacuum_threshold = %s)',
    schema_name, table_name, scale_factor, threshold
  );
END;
$$;

ALTER FUNCTION public.agent_set_autovacuum(text, text, numeric, integer) OWNER TO bluebox_owner;
REVOKE ALL ON FUNCTION public.agent_set_autovacuum(text, text, numeric, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_set_autovacuum(text, text, numeric, integer) TO agent_exec;

CREATE OR REPLACE FUNCTION public.agent_reset_autovacuum(
  schema_name text,
  table_name text
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
  v_relkind "char";
BEGIN
  IF schema_name IS NULL OR table_name IS NULL THEN
    RAISE EXCEPTION 'null argument not allowed' USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF schema_name !~ '^[A-Za-z_][A-Za-z0-9_]*$' OR length(schema_name) > 63 THEN
    RAISE EXCEPTION 'invalid schema identifier: %', schema_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF table_name !~ '^[A-Za-z_][A-Za-z0-9_]*$' OR length(table_name) > 63 THEN
    RAISE EXCEPTION 'invalid table identifier: %', table_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  IF schema_name IN ('pg_catalog', 'information_schema', 'pg_toast', 'agent') THEN
    RAISE EXCEPTION 'protected schema not allowed: %', schema_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  SELECT c.relkind INTO v_relkind
  FROM pg_catalog.pg_class c
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = schema_name AND c.relname = table_name;

  IF v_relkind IS DISTINCT FROM 'r' THEN
    RAISE EXCEPTION 'target %.% is not an ordinary table', schema_name, table_name USING ERRCODE = 'invalid_parameter_value';
  END IF;

  EXECUTE format(
    'ALTER TABLE %I.%I RESET (autovacuum_vacuum_scale_factor, autovacuum_vacuum_threshold)',
    schema_name, table_name
  );
END;
$$;

ALTER FUNCTION public.agent_reset_autovacuum(text, text) OWNER TO bluebox_owner;
REVOKE ALL ON FUNCTION public.agent_reset_autovacuum(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.agent_reset_autovacuum(text, text) TO agent_exec;
