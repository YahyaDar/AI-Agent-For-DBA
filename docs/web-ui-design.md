# pgAgent Web UI & Full Backend Mapping Design

## 1. Architecture & Serving
* **Single-process delivery:** Served directly by FastAPI (`GET /` + `/static/`), bound to `127.0.0.1` by default, zero Node/npm build step.
* **In-process Healer control:** `src/pgagent/api/healer_runner.py` wraps `apscheduler.schedulers.background.BackgroundScheduler` under a `threading.Lock` (with a bounded ring buffer of live cycle log lines) and requires `--workers 1`.

## 2. Full CLI → HTTP API Mapping

| CLI Command | HTTP Endpoint | Behavior & Safety |
|---|---|---|
| `pgagent check` | `GET /checks` | Read-only `run_all_checks(ro)` grouped/sorted with severity & evidence |
| `pgagent once [--dry-run]` | `POST /healer/once` | Runs one serialized `run_cycle()` with optional scoped `dry_run` |
| `pgagent run --every N [--dry-run]` | `POST /healer/start`, `POST /healer/stop`, `GET /healer/status` | Starts/stops `BackgroundScheduler`, returns running state, interval, last run, & live cycle logs |
| `pgagent reset-autovacuum <schema.table> [--dry-run]` | `POST /reset-autovacuum` | Reverts per-table autovacuum via `healer.reset_autovacuum()` (UI confirmation prompt) |
| `pgagent seed-kb` | `POST /seed-kb` | Seeds `appdb.agent.kb_chunks` via `seed_knowledge_base()` |
| `pgagent audit [-n N]` | `GET /audit` | Existing endpoint + UI filters (`verdict`, `tier`, `finding_type`, `status`) & metrics diff |
| `pgagent escalations [-n N] [--all]` | `GET /escalations` | Existing endpoint extended with optional `incident_outcome` (`false_positive` badge) |
| `pgagent diagnose` | `POST /diagnose`, `GET /diagnoses` | Run on-demand Copilot diagnosis + browse saved `appdb.agent.diagnoses` history |
| _Incident Memory_ | `POST /incidents/confirm`, `GET /incidents` | Confirm `resolved` or `false_positive` + browse `appdb.agent.incidents` |

## 3. Advisory Copilot Human-in-the-Loop Flow
1. **Notification & Queue:** Open escalations appear with severity, target, reasons, `live_status` (`still_active`, `shifted_target`, `shifted_or_resolved`), and optional `incident_outcome` badge (`false_positive` stays visible per existing `store.py` behavior, clearly badged).
2. **Human-Readable Advisory:** Clicking **Diagnose with Copilot** calls `POST /diagnose` (with configurable `samples`) and separates:
   * Verification status (`Critic Verified` vs `Deterministic Fallback`) + Voting (`samples_agreeing / samples_total`, `confidence`)
   * Root cause summary
   * Numbered **Recommended Action Steps** (distinguishing direct remediation steps from collapsible `[Runbook: ...]` and `[Incident Memory: ...]` references)
   * Collapsible live evidence telemetry
3. **Awaiting Human Fix (Live Polling):** While the DBA runs SQL fixes in `psql`, the panel polls `GET /escalations` (or refreshes on demand) until `live_status` updates to `shifted_or_resolved`.
4. **Human Outcome Confirmation:** Human clicks **Mark Resolved** or **Mark False Positive** (`POST /incidents/confirm`), persisting to `appdb.agent.incidents`.

## 4. Logs, Summaries & Dashboards
* **Summary Bar:** `bluebox` & `appdb` health, `LLM` config status, Healer state (`Idle` / `Running`), Open Escalations count, and 1-hour Rate-Limit budget (`used / max_actions_per_hour`).
* **Audit & Live Logs:** Filterable `appdb.agent.audit` table with expandable `before_metrics` / `after_metrics`, `Victim Record`, and `PolicyDecision.checks`, plus the live Healer cycle log stream.
