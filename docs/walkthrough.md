# pgAgent Walkthrough

This walkthrough demonstrates **pgAgent** end-to-end against the local PostgreSQL 17 Primary + Streaming Replica Docker lab (`bluebox` Monitored Target + `appdb` Agent Store).

---

## Prerequisites & Lab Startup

1. **Start the PostgreSQL Primary + Replica containers:**
   ```bash
   docker compose up -d
   ```
   Wait until `primary` is healthy (`5432`) and `replica` (`5433`) is streaming in recovery.

2. **Initialize roles, schemas, `SECURITY DEFINER` wrappers, and pgvector tables:**
   ```bash
   docker compose exec -T primary psql -U postgres -v ON_ERROR_STOP=1 < scripts/setup.sql
   ```

3. **Seed the Agent Store knowledge base (`appdb.agent.kb_chunks`):**
   ```bash
   uv run python -m pgagent.cli seed-kb
   ```
   Expected output:
   ```text
   seeded 15 knowledge base chunk(s) into appdb.agent.kb_chunks
   ```

---

## Step 1: Inject Fault Scenarios & Inspect Health (`pgagent check`)

Inject a low-risk table bloat scenario (`public.bloat_test`) and a stale planner statistics scenario (`public.stale_test`), then run read-only detection via `agent_ro`:

```bash
uv run python -m scenarios.run bloat inject
uv run python -m scenarios.run stale_stats inject
uv run pgagent check
```

Observed output:
```text
Injected bloat into public.bloat_test (autovacuum disabled on it).
[bloat] inject done
Injected stale stats on public.stale_test.
[stale_stats] inject done
warning  stale_stats      public.stale_test            {'live': 502000, 'mod_since_analyze': 501000}
critical table_bloat      public.bloat_test            {'live': 100000, 'dead': 699952, 'dead_ratio': 0.875}
warning  autovacuum_lag   public.bloat_test            {'live': 100000, 'dead': 699952, 'effective_threshold': 20050, 'reloptions': ['autovacuum_enabled=false']}
warning  stale_stats      public.bloat_test            {'live': 100000, 'mod_since_analyze': 900000}
critical replication_lag  replica:walreceiver          {'lag_bytes': 9894200, 'state': 'streaming', 'replay_lag_s': 1.476533}
5 finding(s)
```

`pgagent check` is strictly read-only (`default_transaction_read_only=on`, `statement_timeout=5s`) and modifies nothing.

---

## Step 2: Run the Autonomous Healer (`pgagent once`)

Run one detect → Policy Engine gate → execute → post-condition → audit cycle:

```bash
uv run pgagent once
```

Observed output:
```text
[cycle] 4 finding(s)
[allow] analyze_table public.stale_test -> success (65ms)
[allow] vacuum_table public.bloat_test -> success (105ms)
[allow] tune_autovacuum public.bloat_test -> failed ERROR: must be owner of table bloat_test
...
[allow] analyze_table public.bloat_test -> success (107ms)
```

- Low-risk findings (`stale_stats`, `table_bloat`) are autonomously remediated by `agent_exec` (`ANALYZE`, `VACUUM`) and verified with before/after metric snapshots.
- Notice `tune_autovacuum` failed cleanly on `public.bloat_test` because `bloat_test` was created by `postgres` rather than `bluebox_owner` (the `SECURITY DEFINER` wrapper enforces least-privilege ownership boundaries).

---

## Step 3: High-Risk Escalation & Alerting (`pgagent escalations`)

Pause WAL replay on the streaming replica to trigger a high-risk `replication_lag` anomaly:

```bash
uv run python -m scenarios.run replication_lag inject --duration 15
uv run pgagent once
```

Because `replication_lag` is classified as `RiskTier.HIGH`, `healer.propose()` returns `None` and the Policy Engine immediately emits an **Escalation Alert** without executing any writes or blocking the Healer loop on an LLM call:

```text
[cycle] 2 finding(s)
[ESCALATE ALERT] audit_id=cb6eb8f4-4204-4dc4-86cd-9327fe8ca31f finding_id=5e1d9b22-b12f-490f-b79c-9dd614ce47af finding_type=replication_lag severity=critical target=replica:walreceiver tier=high reasons='no autonomous action defined: route to advisory copilot / human' evidence={"lag_bytes":15493816,"replay_lag_s":15.195148,"state":"streaming"} next='pgagent diagnose --finding-id 5e1d9b22-b12f-490f-b79c-9dd614ce47af'
```

List open escalations ready for diagnosis:

```bash
uv run pgagent escalations -n 5
```

```text
2026-12-03 01:13:07 high   replication_lag            replica:walreceiver          finding_id=5e1d9b22-b12f-490f-b79c-9dd614ce47af  no autonomous action defined: route to advisory copilot / human  -> pgagent diagnose --finding-id 5e1d9b22-b12f-490f-b79c-9dd614ce47af
1 escalation(s)
```

---

## Step 4: On-Demand Advisory Copilot Diagnosis (`pgagent diagnose`)

Invoke the read-only Advisory Copilot for the escalated `finding_id`:

```bash
uv run pgagent diagnose --finding-id 5e1d9b22-b12f-490f-b79c-9dd614ce47af
```

When an OpenRouter API key is configured (`LLM_API_KEY` / `OPENROUTER_API_KEY`), the Copilot runs **Self-Consistency Voting** (`copilot_samples=3`) + a **Critic** check over live `bluebox` telemetry and `pgvector`-retrieved runbooks/Incident Memory. Without an API key, it falls back deterministically to live telemetry + retrieved runbooks without guessing a root cause:

```text
=== Advisory Copilot Diagnosis Report ===
Question:   Diagnose escalated finding 5e1d9b22-b12f-490f-b79c-9dd614ce47af (replication_lag, severity=critical, target=replica:walreceiver, reasons=no autonomous action defined: route to advisory copilot / human)
Mode:       DETERMINISTIC FALLBACK (no LLM root-cause guess)
Voting:     0/3 agreeing | confidence=0.00 | critic_passed=None
Root Cause: None (see live evidence and runbooks below)

Live Evidence:
  - Escalated finding replication_lag on replica:walreceiver (critical): STILL ACTIVE in live bluebox telemetry
  - Live finding [warning] stale_stats on public.lag_test: {"live": 140000, "mod_since_analyze": 110000}
  - Live finding [critical] replication_lag on replica:walreceiver: {"lag_bytes": 15494816, "replay_lag_s": 19.784782, "state": "streaming"}
  - Live connections: 2/100 active client backends
  - Live replica walreceiver: state=streaming, lag_bytes=15494816, replay_lag_s=19.784782
  - Database bluebox cumulative deadlocks=1

Recommended Steps (Advisory — Human DBA Review Required):
  1. Deterministic fallback active (LLM unavailable: OpenRouter API key is not configured (set LLM_API_KEY or OPENROUTER_API_KEY)): review live evidence above before taking action.
  2. [Runbook: Streaming Replication Lag Diagnosis] ...
  3. [Runbook: PostgreSQL 17 Reference: Streaming Replication, LSN Lag & Replication Slots] ...
  4. [Runbook: Inactive Replication Slots & Unbounded WAL Retention] ...
```

---

## Step 5: FastAPI Service Walkthrough (with Screenshots)

Start the HTTP API service:

```bash
uv run uvicorn pgagent.api.app:app --host 127.0.0.1 --port 8000
```

### 1. Interactive Swagger UI (`GET /docs`)

The OpenAPI 3.1 UI exposes all five endpoints: `GET /health`, `GET /audit`, `GET /escalations`, `POST /diagnose`, and `POST /incidents/confirm`.

![FastAPI Swagger UI Overview](images/01-swagger-ui-overview.png)

Expanding `POST /diagnose` shows the request schema (`finding_id`, `question`, `samples`) and `DiagnosisReport` response schema:

![Swagger UI POST /diagnose](images/02-swagger-diagnose-endpoint.png)

### 2. Dual-Database Health & Config (`GET /health`)

Probes both `bluebox` (`agent_ro`) and `appdb` (`agent_store`) and returns active safety/copilot configuration:

![GET /health response](images/03-api-health.png)

### 3. Live-Enriched Escalations (`GET /escalations`)

Returns open escalations from `appdb.agent.audit` enriched against live `bluebox` telemetry (`still_active`, `live_status`, `live_evidence`):

![GET /escalations response](images/04-api-escalations.png)

### 4. Immutable Audit Trail (`GET /audit?limit=10`)

Returns recent `AuditRecord` entries with full `finding`, `action`, `decision` (`allow`/`deny`/`escalate`), `before_metrics`, `after_metrics`, and `result`:

![GET /audit response](images/05-api-audit-trail.png)

### 5. Confirming Incident Memory (`POST /incidents/confirm`)

Once a human DBA resolves an escalated incident, they can record the confirmed outcome (`resolved` or `false_positive`) into `appdb.agent.incidents` so future `pgagent diagnose` runs retrieve it as untrusted historical context:

```bash
curl -s -X POST http://127.0.0.1:8000/incidents/confirm \
  -H "Content-Type: application/json" \
  -d '{
    "finding_id": "5e1d9b22-b12f-490f-b79c-9dd614ce47af",
    "title": "Replica WAL replay paused during maintenance",
    "diagnosis_summary": "Streaming replica replay was paused, causing 15.5 MB WAL lag.",
    "remediation": "Resumed WAL replay with SELECT pg_wal_replay_resume() on replica.",
    "outcome": "resolved",
    "confirmed_by": "dba_oncall"
  }'
```

---

## Step 6: Cleanup

Clean up the injected lab faults when finished:

```bash
uv run python -m scenarios.run replication_lag cleanup
uv run python -m scenarios.run bloat cleanup
uv run python -m scenarios.run stale_stats cleanup
```
