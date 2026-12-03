# Advisory Copilot End-to-End Walkthrough (with Screenshots)

This walkthrough shows the complete human-in-the-loop lifecycle of **pgAgent's Advisory Copilot** (`openrouter/free` + `appdb` RAG & Incident Memory):

1. **A high-risk issue pops up** and how the human DBA is **notified** (`[ESCALATE ALERT]`, `pgagent escalations`, and `GET /escalations`).
2. **How recommendations are provided** (`POST /diagnose` / `pgagent diagnose`) using live telemetry, `pgvector` runbooks, Self-Consistency Voting, and Critic verification.
3. **How the human solves the issue** on the target PostgreSQL cluster and confirms live telemetry clears (`still_active: false`, `live_status: "shifted_or_resolved"`).
4. **How the human marks an issue as `resolved` or `false_positive`** (`POST /incidents/confirm`).
5. **What happens after**: queue filtering (`open_only=true` vs `--all` / `open_only=false`), persistence in `appdb.agent.incidents`, and **Incident Memory** retrieval in future Copilot diagnoses.

---

## Prerequisites

1. **Configure `.env`** with your OpenRouter key and model:
   ```env
   LLM_API_KEY=<your-openrouter-api-key>
   LLM_MODEL=openrouter/free
   ```
2. **Start the lab & seed the knowledge base:**
   ```bash
   docker compose up -d
   docker compose exec -T primary psql -U postgres -v ON_ERROR_STOP=1 < scripts/setup.sql
   uv run pgagent seed-kb
   uv run uvicorn pgagent.api.app:app --host 127.0.0.1 --port 8000
   ```

---

## 1. High-Risk Issue Pops Up & Human Notification

When the Healer (`pgagent once` or `pgagent run`) detects a `RiskTier.HIGH` anomaly (`replication_lag`, `index_waste`, `lock_wait`, `inactive_replication_slot`, `prepared_xact`, `sequence_exhaustion`, or `deadlock`), `healer.propose()` returns `None`.

Per [ADR-0003](adr/0003-immediate-escalation-on-demand-copilot.md), the Healer does **not** execute writes and does **not** block on an LLM call. Instead, it immediately:
* Records `Verdict.ESCALATE` in `appdb.agent.audit`.
* Prints an `[ESCALATE ALERT]` with `finding_id`, `severity`, `target`, `evidence`, and the exact `pgagent diagnose --finding-id <uuid>` command.
* Surfaces the open escalation in both `pgagent escalations` and `GET /escalations`.

![CLI Escalation Alert and Open Escalations](images/copilot-01-cli-escalation-alert.png)

In the HTTP API (`GET /escalations?limit=4`), each escalated audit entry is enriched against live `bluebox` telemetry, showing `"still_active": true` and `"live_status": "still_active"` (here: critical `replication_lag` on `replica:walreceiver` with `16+ MB` lag, plus three `index_waste` findings):

![GET /escalations showing active high-risk issues](images/copilot-02-api-escalations-active.png)

---

## 2. How Recommendations Are Provided (`POST /diagnose` / `pgagent diagnose`)

The human DBA invokes the read-only **Advisory Copilot** for `finding_id=f87cc051-4471-480d-ae16-a48a9e3662bc`:

* **CLI:** `uv run pgagent diagnose --finding-id f87cc051-4471-480d-ae16-a48a9e3662bc`
* **API (`POST /diagnose`):** `{"finding_id": "f87cc051-4471-480d-ae16-a48a9e3662bc", "samples": 3}`

Behind the scenes (`src/pgagent/copilot/pipeline.py`):
1. Collects a real-time read-only snapshot from `bluebox` via `agent_ro` (active findings, lock graph, table/index stats, replication status, `pg_stat_statements` + `EXPLAIN` without `ANALYZE`).
2. Retrieves matching runbooks from `appdb.agent.kb_chunks` and past **Incident Memory** from `appdb.agent.incidents` wrapped in `<untrusted_data>` tags.
3. Runs **Self-Consistency Voting** (`samples=3`) and a **Critic** check (`critic_passed: true`, `confidence: 0.927`, `samples_agreeing: 3/3`, `fallback_used: false`).
   *(Note: If the Critic detects ungrounded query text, mismatched metrics, or destructive SQL, it sets `critic_passed: false` and safely falls back to verified live telemetry + retrieved runbooks without guessing.)*
4. Persists the full trace to `appdb.agent.diagnoses`.

![Swagger UI POST /diagnose live response](images/copilot-03-swagger-diagnose-response.png)

---

## 3. How the Human Solves the Issue

Using the live telemetry and runbook guidance, the human DBA inspects the replica (`SELECT pg_is_wal_replay_paused();` returns `t`), resumes WAL replay (`SELECT pg_wal_replay_resume();`), and verifies via `pg_stat_replication` (`lag_bytes = 0`) and `pgagent check` that `replication_lag` has cleared:

![Human DBA solves replication_lag and verifies with pgagent check](images/copilot-04-human-solves-issue.png)

Refreshing `GET /escalations?limit=4` now reflects live reality—finding `f87cc051-4471-480d-ae16-a48a9e3662bc` automatically transitions to `"still_active": false` and `"live_status": "shifted_or_resolved"` before the DBA even confirms it:

![GET /escalations showing live_status shifted_or_resolved](images/copilot-05-escalations-shifted-or-resolved.png)

---

## 4. How the Human Marks an Issue as `resolved` or `false_positive`

The DBA records the human-confirmed outcome in **Incident Memory** (`appdb.agent.incidents`) via `POST /incidents/confirm`.

### Option A: Mark as `resolved`

For `replication_lag` (`f87cc051-4471-480d-ae16-a48a9e3662bc`), the DBA submits `"outcome": "resolved"` with a summary of the root cause and fix (`SELECT pg_wal_replay_resume();`), receiving HTTP `201 Created` (`"confirmed": true`):

![POST /incidents/confirm marking replication_lag as resolved](images/copilot-06-confirm-resolved.png)

### Option B: Mark as `false_positive`

For `index_waste` on `bluebox.rental` (`236c8099-965d-46de-a4bd-f870db9b5173`), `idx_scan = 0` occurred only because the fresh lab workload had not yet exercised those queries. The DBA submits `"outcome": "false_positive"` so future Copilot runs know not to recommend dropping those indexes:

![POST /incidents/confirm marking bluebox.rental index_waste as false_positive](images/copilot-07-confirm-false-positive.png)

---

## 5. What Happens After Confirmation

### A. Open Escalations Queue vs. Audit History

* Confirmed **`resolved`** findings (`f87cc051-4471-480d-ae16-a48a9e3662bc`) are automatically filtered out of the open queue (`GET /escalations` default `open_only=true` and `pgagent escalations`), while remaining visible in full history (`GET /escalations?open_only=false` and `pgagent escalations --all`).
* Confirmed **`false_positive`** findings (`236c8099-965d-46de-a4bd-f870db9b5173`) are stored in `appdb.agent.incidents` with `confirmed = TRUE, outcome = 'false_positive'`. Because `list_escalations()` in `src/pgagent/audit/store.py` filters `open_only=True` specifically on `i.outcome = 'resolved'`, `false_positive` items remain visible in `GET /escalations` while the underlying detector condition is still active.

![GET /escalations after confirmation](images/copilot-08-open-escalations-after.png)

CLI view of `pgagent escalations`, `pgagent escalations --all`, and `appdb.agent.incidents`:

![CLI escalations and agent.incidents after confirmation](images/copilot-09-cli-after-confirmation.png)

### B. Incident Memory Retrieved in Future Copilot Diagnoses

When a DBA later asks a related question via `POST /diagnose` (`{"question": "Why did replica:walreceiver lag earlier and how did we fix it?", "samples": 3}`):

1. Live telemetry confirms `lag_bytes=0, replay_lag_s=None`:

![Follow-up POST /diagnose live telemetry after resolution](images/copilot-10-diagnose-after-top.png)

2. Vector similarity search over `appdb.agent.incidents` retrieves **both** confirmed Incident Memory records (`outcome: false_positive` and `outcome: resolved`, confirmed by `dba_oncall`) as untrusted historical context alongside runbooks:

![Follow-up POST /diagnose retrieving confirmed Incident Memory](images/copilot-11-diagnose-after-incident-memory.png)
