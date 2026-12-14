import assert from "node:assert/strict";
import test from "node:test";

import {
  buildSummaryViewModel,
  escapeHtml,
  formatEvidenceEntries,
  formatHealerStatus,
  groupAndFilterFindings,
} from "../../src/pgagent/api/static/js/formatters.js";

test("formatHealerStatus renders Idle, Running every Ns, mode badge, and errors", () => {
  const idleDry = formatHealerStatus({
    running: false,
    every_s: null,
    dry_run: true,
    last_run_at: null,
    next_run_at: null,
    last_error: null,
  });
  assert.equal(idleDry.status, "Idle");
  assert.equal(idleDry.state, "idle");
  assert.equal(idleDry.modeBadge, "Dry-Run");
  assert.equal(idleDry.meta, "Manual cycles only");

  const runningLive = formatHealerStatus({
    running: true,
    every_s: 30,
    dry_run: false,
    last_run_at: "2026-12-14T18:00:00Z",
    next_run_at: "2026-12-14T18:00:30Z",
    last_error: null,
  });
  assert.equal(runningLive.status, "Running every 30s");
  assert.equal(runningLive.state, "ok");
  assert.equal(runningLive.modeBadge, "Live");
  assert.match(runningLive.meta, /Last run/i);

  const errored = formatHealerStatus({
    running: true,
    every_s: 15,
    dry_run: true,
    last_run_at: null,
    next_run_at: null,
    last_error: "bluebox timeout",
  });
  assert.equal(errored.status, "Running every 15s");
  assert.equal(errored.state, "warn");
  assert.match(errored.meta, /bluebox timeout/);

  const missing = formatHealerStatus(null);
  assert.equal(missing.status, "Unavailable");
  assert.equal(missing.state, "error");
});

test("buildSummaryViewModel maps healthy, degraded, and partial summary/health payloads", () => {
  const healthy = buildSummaryViewModel(
    {
      status: "ok",
      bluebox: { connected: true, database: "bluebox", role: "agent_ro", error: null },
      appdb: { connected: true, database: "appdb", role: "agent_store", error: null },
      llm_configured: true,
      llm_model: "openrouter/free",
      healer: {
        running: false,
        every_s: null,
        dry_run: true,
        last_run_at: null,
        next_run_at: null,
        last_error: null,
      },
      open_escalations: 3,
      active_findings: {
        total: 4,
        by_severity: { critical: 1, warning: 3, info: 0 },
        by_tier: { low: 1, medium: 2, high: 1 },
      },
      rate_limit: { actions_last_hour: 5, max_actions_per_hour: 20 },
      recent_verdicts: { allow: 11, deny: 2, escalate: 4 },
    },
    {
      status: "ok",
      bluebox: { connected: true, database: "bluebox", role: "agent_ro", error: null },
      appdb: { connected: true, database: "appdb", role: "agent_store", error: null },
      config: {
        dry_run: true,
        cooldown_s: 90,
        max_actions_per_hour: 20,
        llm_model: "openrouter/free",
        llm_configured: true,
        copilot_samples: 3,
        copilot_confidence_threshold: 0.65,
        copilot_rag_top_k: 4,
      },
    },
  );

  assert.equal(healthy.overall.state, "ok");
  assert.equal(healthy.overall.label, "Healthy");
  assert.equal(healthy.bluebox.state, "ok");
  assert.equal(healthy.bluebox.status, "Connected");
  assert.equal(healthy.bluebox.meta, "bluebox · agent_ro");
  assert.equal(healthy.appdb.meta, "appdb · agent_store");
  assert.equal(healthy.llm.state, "ok");
  assert.equal(healthy.llm.status, "Configured");
  assert.equal(healthy.llm.meta, "openrouter/free");
  assert.equal(healthy.escalations.state, "warn");
  assert.equal(healthy.escalations.count, 3);
  assert.equal(healthy.escalations.status, "3 open");
  assert.equal(healthy.rateLimit.state, "ok");
  assert.equal(healthy.rateLimit.status, "5 / 20");
  assert.equal(healthy.rateLimit.percent, 25);
  assert.equal(healthy.config.cooldown_s, 90);

  const degraded = buildSummaryViewModel(
    {
      status: "degraded",
      bluebox: {
        connected: false,
        database: "bluebox",
        role: "agent_ro",
        error: "connection refused",
      },
      appdb: { connected: true, database: "appdb", role: "agent_store", error: null },
      llm_configured: false,
      llm_model: "openrouter/free",
      healer: {
        running: true,
        every_s: 30,
        dry_run: false,
        last_run_at: null,
        next_run_at: null,
        last_error: null,
      },
      open_escalations: 0,
      active_findings: {
        total: 0,
        by_severity: { critical: 0, warning: 0, info: 0 },
        by_tier: { low: 0, medium: 0, high: 0 },
      },
      rate_limit: { actions_last_hour: 20, max_actions_per_hour: 20 },
      recent_verdicts: { allow: 0, deny: 0, escalate: 0 },
    },
    null,
  );

  assert.equal(degraded.overall.state, "degraded");
  assert.equal(degraded.overall.label, "Degraded");
  assert.equal(degraded.bluebox.state, "error");
  assert.equal(degraded.bluebox.status, "Disconnected");
  assert.match(degraded.bluebox.meta, /connection refused/);
  assert.equal(degraded.llm.state, "warn");
  assert.equal(degraded.llm.status, "Not Configured");
  assert.equal(degraded.escalations.state, "ok");
  assert.equal(degraded.escalations.status, "0 open");
  assert.equal(degraded.rateLimit.state, "error");
  assert.equal(degraded.rateLimit.percent, 100);
  assert.equal(degraded.activeFindings, null);

  const appdbDown = buildSummaryViewModel(
    {
      status: "degraded",
      bluebox: { connected: true, database: "bluebox", role: "agent_ro", error: null },
      appdb: {
        connected: false,
        database: "appdb",
        role: "agent_store",
        error: "appdb refused",
      },
      llm_configured: true,
      llm_model: "openrouter/free",
      healer: {
        running: false,
        every_s: null,
        dry_run: true,
        last_run_at: null,
        next_run_at: null,
        last_error: null,
      },
      open_escalations: 0,
      active_findings: {
        total: 1,
        by_severity: { critical: 0, warning: 1, info: 0 },
        by_tier: { low: 0, medium: 0, high: 1 },
      },
      rate_limit: { actions_last_hour: 0, max_actions_per_hour: 15 },
      recent_verdicts: { allow: 0, deny: 0, escalate: 0 },
    },
    null,
  );
  assert.equal(appdbDown.appdb.state, "error");
  assert.equal(appdbDown.escalations.state, "error");
  assert.equal(appdbDown.escalations.status, "—");
  assert.match(appdbDown.escalations.meta, /unavailable/i);
  assert.equal(appdbDown.rateLimit.state, "error");
  assert.equal(appdbDown.rateLimit.status, "— / 15");
  assert.equal(appdbDown.recentVerdicts, null);
  assert.equal(appdbDown.activeFindings.total, 1);

  const healthOnly = buildSummaryViewModel(null, {
    status: "ok",
    bluebox: { connected: true, database: "bluebox", role: "agent_ro", error: null },
    appdb: { connected: true, database: "appdb", role: "agent_store", error: null },
    config: {
      dry_run: true,
      cooldown_s: 60,
      max_actions_per_hour: 10,
      llm_model: "claude-sonnet",
      llm_configured: true,
      copilot_samples: 3,
      copilot_confidence_threshold: 0.7,
      copilot_rag_top_k: 5,
    },
  });
  assert.equal(healthOnly.bluebox.state, "ok");
  assert.equal(healthOnly.llm.meta, "claude-sonnet");
  assert.equal(healthOnly.healer.state, "error");
  assert.equal(healthOnly.rateLimit.status, "— / 10");
});

test("groupAndFilterFindings orders by severity, counts totals, and filters by severity and query", () => {
  const findings = [
    {
      id: "f-info",
      type: "stale_stats",
      severity: "info",
      target: "public.rentals",
      evidence: { mod_since_analyze: 5000 },
    },
    {
      id: "f-warn-b",
      type: "table_bloat",
      severity: "warning",
      target: "public.orders",
      evidence: { dead: 15000, dead_ratio: 0.35 },
    },
    {
      id: "f-crit",
      type: "sequence_exhaustion",
      severity: "critical",
      target: "public.orders_id_seq",
      evidence: { last_value: 1950000000, max_value: 2147483647, ratio: 0.908 },
    },
    {
      id: "f-warn-a",
      type: "autovacuum_lag",
      severity: "warning",
      target: "public.events",
      evidence: { dead: 50000, app: "ingest_worker" },
    },
  ];

  const allResult = groupAndFilterFindings(findings);
  assert.deepEqual(allResult.counts, { all: 4, critical: 1, warning: 2, info: 1 });
  assert.equal(allResult.totalVisible, 4);
  assert.deepEqual(
    allResult.groups.map((g) => g.severity),
    ["critical", "warning", "info"],
  );
  assert.deepEqual(
    allResult.groups[1].items.map((f) => f.id),
    ["f-warn-a", "f-warn-b"],
  );

  const warnOnly = groupAndFilterFindings(findings, { severity: "warning" });
  assert.deepEqual(warnOnly.counts, { all: 4, critical: 1, warning: 2, info: 1 });
  assert.equal(warnOnly.totalVisible, 2);
  assert.deepEqual(
    warnOnly.groups.map((g) => g.severity),
    ["warning"],
  );

  const queryMatch = groupAndFilterFindings(findings, { query: "INGEST_WORKER" });
  assert.equal(queryMatch.totalVisible, 1);
  assert.equal(queryMatch.groups[0].items[0].id, "f-warn-a");

  const labelQuery = groupAndFilterFindings(findings, { query: "sequence exhaustion" });
  assert.equal(labelQuery.totalVisible, 1);
  assert.equal(labelQuery.groups[0].items[0].id, "f-crit");
});

test("formatEvidenceEntries formats bytes, ratios, durations, PIDs, and nested structures without [object Object]", () => {
  const entries = formatEvidenceEntries({
    pid: 4242,
    live: 10000,
    dead_ratio: 0.667,
    retained_wal_bytes: 524288000,
    idle_s: 90.5,
    age_s: 3665,
    waiter_pids: [101, 102],
    bloated_indexes: [{ index_name: "idx_orders_created", bloat_ratio: 0.62 }],
    reloptions: null,
  });

  const byKey = Object.fromEntries(entries.map((e) => [e.key, e]));
  assert.equal(byKey.pid.value, "4242");
  assert.equal(byKey.live.value, "10,000");
  assert.equal(byKey.dead_ratio.value, "66.7%");
  assert.equal(byKey.retained_wal_bytes.value, "500.0 MiB");
  assert.equal(byKey.idle_s.value, "1m 30.5s");
  assert.equal(byKey.age_s.value, "1h 1m");
  assert.equal(byKey.waiter_pids.value, "101, 102");
  assert.doesNotMatch(byKey.bloated_indexes.value, /\[object Object\]/);
  assert.match(byKey.bloated_indexes.value, /idx_orders_created/);
  assert.equal(byKey.reloptions.value, "—");
});

test("escapeHtml neutralizes HTML control characters", () => {
  assert.equal(
    escapeHtml(`<script>alert("x" & 'y')</script>`),
    "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
  );
  assert.equal(escapeHtml(null), "");
});



