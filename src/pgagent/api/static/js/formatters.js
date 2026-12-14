export function formatTimestamp(value) {
  if (!value) {
    return "—";
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function formatHealerStatus(healer) {
  if (!healer || typeof healer !== "object") {
    return {
      status: "Unavailable",
      state: "error",
      modeBadge: null,
      meta: "No healer status reported",
    };
  }

  const modeBadge = healer.dry_run ? "Dry-Run" : "Live";
  const status = healer.running
    ? `Running every ${healer.every_s ?? "?"}s`
    : "Idle";

  let state = healer.running ? "ok" : "idle";
  let meta = healer.last_run_at
    ? `Last run ${formatTimestamp(healer.last_run_at)}`
    : healer.running
      ? "Scheduled; awaiting next tick"
      : "Manual cycles only";

  if (healer.last_error) {
    state = "warn";
    meta = `Error: ${healer.last_error}`;
  }

  return { status, state, modeBadge, meta };
}

function formatDatabaseCard(db, fallbackName) {
  if (!db || typeof db !== "object") {
    return {
      state: "error",
      status: "Unavailable",
      meta: fallbackName,
    };
  }
  const name = db.database || fallbackName;
  if (db.connected) {
    return {
      state: "ok",
      status: "Connected",
      meta: db.role ? `${name} · ${db.role}` : name,
    };
  }
  return {
    state: "error",
    status: "Disconnected",
    meta: db.error ? `${name} — ${db.error}` : `${name} unreachable`,
  };
}

export function buildSummaryViewModel(summary, health = null) {
  const blueboxRaw = summary?.bluebox ?? health?.bluebox ?? null;
  const appdbRaw = summary?.appdb ?? health?.appdb ?? null;
  const config = health?.config ?? null;

  const blueboxConnected = blueboxRaw?.connected === true;
  const appdbConnected = appdbRaw?.connected === true;

  const bluebox = formatDatabaseCard(blueboxRaw, "bluebox");
  const appdb = formatDatabaseCard(appdbRaw, "appdb");

  const statusRaw = summary?.status ?? health?.status ?? null;
  const overall =
    statusRaw === "ok"
      ? { state: "ok", label: "Healthy" }
      : statusRaw === "degraded"
        ? { state: "degraded", label: "Degraded" }
        : { state: "error", label: "Offline" };

  const llmConfigured = summary?.llm_configured ?? config?.llm_configured ?? null;
  const llmModel = summary?.llm_model ?? config?.llm_model ?? "—";
  const llm =
    llmConfigured === null
      ? { state: "error", status: "Unavailable", meta: llmModel }
      : llmConfigured
        ? { state: "ok", status: "Configured", meta: llmModel }
        : { state: "warn", status: "Not Configured", meta: llmModel };

  const healer = formatHealerStatus(summary?.healer ?? null);

  const hasLiveStoreMetrics = Boolean(summary) && appdbConnected;
  const hasEscalations = hasLiveStoreMetrics && typeof summary?.open_escalations === "number";
  const escCount = hasEscalations ? summary.open_escalations : 0;
  const escalations = hasEscalations
    ? {
        state: escCount > 0 ? "warn" : "ok",
        count: escCount,
        status: `${escCount} open`,
        meta: escCount > 0 ? "Requires DBA review" : "Queue clear",
      }
    : {
        state: "error",
        count: 0,
        status: "—",
        meta: summary ? "Agent Store unavailable" : "Summary unavailable",
      };

  const used = summary?.rate_limit?.actions_last_hour;
  const max = summary?.rate_limit?.max_actions_per_hour ?? config?.max_actions_per_hour;
  const maxLabel = typeof max === "number" ? String(max) : "—";
  let rateLimit;
  if (hasLiveStoreMetrics && typeof used === "number" && typeof max === "number" && max > 0) {
    const percent = Math.min(100, Math.max(0, Math.round((used / max) * 100)));
    const state = used >= max ? "error" : percent >= 75 ? "warn" : "ok";
    rateLimit = {
      state,
      used,
      max,
      status: `${used} / ${max}`,
      percent,
      meta: `${percent}% of hourly budget used`,
    };
  } else {
    rateLimit = {
      state: summary && !appdbConnected ? "error" : "idle",
      used: null,
      max: typeof max === "number" ? max : null,
      status: `— / ${maxLabel}`,
      percent: 0,
      meta: summary && !appdbConnected ? "Agent Store unavailable" : "Autonomous actions budget",
    };
  }

  return {
    overall,
    bluebox,
    appdb,
    llm,
    healer,
    escalations,
    rateLimit,
    activeFindings: summary && blueboxConnected ? summary.active_findings ?? null : null,
    recentVerdicts: hasLiveStoreMetrics ? summary.recent_verdicts ?? null : null,
    config,
  };
}

export const SEVERITY_ORDER = ["critical", "warning", "info"];
const SEVERITY_LABELS = {
  critical: "Critical",
  warning: "Warning",
  info: "Info",
};

const FINDING_TYPE_LABELS = {
  table_bloat: "Table Bloat",
  index_bloat: "Index Bloat",
  stale_stats: "Stale Stats",
  lock_wait: "Lock Wait",
  idle_in_txn: "Idle in Transaction",
  replication_lag: "Replication Lag",
  deadlock: "Deadlock",
  xid_wraparound: "XID Wraparound",
  conn_exhaustion: "Connection Exhaustion",
  runaway_query: "Runaway Query",
  autovacuum_lag: "Autovacuum Lag",
  inactive_replication_slot: "Inactive Replication Slot",
  prepared_xact: "Prepared Transaction",
  sequence_exhaustion: "Sequence Exhaustion",
  index_waste: "Index Waste",
};

export function formatFindingType(type) {
  if (!type) {
    return "Unknown";
  }
  const key = String(type);
  if (Object.hasOwn(FINDING_TYPE_LABELS, key)) {
    return FINDING_TYPE_LABELS[key];
  }
  return key
    .split("_")
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join(" ");
}

export function normalizeSeverity(sev) {
  const lower = String(sev || "info").toLowerCase();
  return SEVERITY_ORDER.includes(lower) ? lower : "info";
}

export function groupAndFilterFindings(findings, { severity = "all", query = "" } = {}) {
  const list = Array.isArray(findings) ? findings : [];
  const counts = { all: list.length, critical: 0, warning: 0, info: 0 };
  for (const item of list) {
    counts[normalizeSeverity(item?.severity)] += 1;
  }

  const normalizedQuery = String(query || "").trim().toLowerCase();
  const buckets = { critical: [], warning: [], info: [] };

  for (const item of list) {
    const sev = normalizeSeverity(item?.severity);
    if (severity !== "all" && sev !== severity) {
      continue;
    }
    if (normalizedQuery) {
      const haystack = [
        item?.type || "",
        formatFindingType(item?.type),
        item?.target || "",
        JSON.stringify(item?.evidence ?? {}),
      ]
        .join(" ")
        .toLowerCase();
      if (!haystack.includes(normalizedQuery)) {
        continue;
      }
    }
    buckets[sev].push(item);
  }

  const groups = [];
  let totalVisible = 0;
  for (const sev of SEVERITY_ORDER) {
    const items = buckets[sev].sort((a, b) => {
      const typeCmp = String(a?.type || "").localeCompare(String(b?.type || ""));
      if (typeCmp !== 0) {
        return typeCmp;
      }
      return String(a?.target || "").localeCompare(String(b?.target || ""));
    });
    if (items.length > 0) {
      groups.push({
        severity: sev,
        label: SEVERITY_LABELS[sev],
        items,
      });
      totalVisible += items.length;
    }
  }

  return { counts, totalVisible, groups };
}

const RAW_ID_KEYS = new Set(["pid", "blocker_pid", "xid", "xmin", "catalog_xmin"]);
const RATIO_KEYS = new Set(["ratio", "dead_ratio", "bloat_ratio", "usage_ratio", "threshold_ratio"]);

function formatBytes(bytes) {
  if (bytes === 0) {
    return "0 B";
  }
  const abs = Math.abs(bytes);
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let idx = 0;
  let val = abs;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const signed = bytes < 0 ? -val : val;
  return idx === 0 ? `${signed} B` : `${signed.toFixed(1)} ${units[idx]}`;
}

function formatDurationSeconds(seconds) {
  if (seconds < 60) {
    return Number.isInteger(seconds) ? `${seconds}s` : `${Number(seconds.toFixed(1))}s`;
  }
  if (seconds < 3600) {
    const mins = Math.floor(seconds / 60);
    const rem = Number((seconds - mins * 60).toFixed(1));
    return rem > 0 ? `${mins}m ${rem}s` : `${mins}m`;
  }
  const hours = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds - hours * 3600) / 60);
  return mins > 0 ? `${hours}h ${mins}m` : `${hours}h`;
}

function formatEvidenceLabel(key) {
  return String(key)
    .split("_")
    .filter(Boolean)
    .map((part) => {
      if (part === "pid" || part === "pids" || part === "xid" || part === "wal" || part === "gid") {
        return part.toUpperCase();
      }
      return part.charAt(0).toUpperCase() + part.slice(1);
    })
    .join(" ");
}

function formatObjectEntries(obj) {
  return Object.entries(obj)
    .map(([k, v]) => `${k}: ${formatEvidenceValue(k, v)}`)
    .join(", ");
}

function formatEvidenceValue(key, value) {
  if (value === null || value === undefined || value === "") {
    return "—";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      return String(value);
    }
    if (RAW_ID_KEYS.has(key)) {
      return String(value);
    }
    if (key.endsWith("_bytes")) {
      return formatBytes(value);
    }
    if (RATIO_KEYS.has(key) || key.endsWith("_ratio")) {
      return `${(value * 100).toFixed(1)}%`;
    }
    if (key.endsWith("_s")) {
      return formatDurationSeconds(value);
    }
    return value.toLocaleString("en-US");
  }
  if (Array.isArray(value)) {
    if (value.length === 0) {
      return "none";
    }
    const allPrimitive = value.every((v) => v === null || typeof v !== "object");
    if (allPrimitive) {
      return value.join(", ");
    }
    return value
      .map((item) => {
        if (Array.isArray(item)) {
          return `[${item.join(", ")}]`;
        }
        if (item && typeof item === "object") {
          return formatObjectEntries(item);
        }
        return String(item);
      })
      .join(" | ");
  }
  if (typeof value === "object") {
    return formatObjectEntries(value);
  }
  return String(value);
}

export function formatEvidenceEntries(evidence) {
  if (!evidence || typeof evidence !== "object") {
    return [];
  }
  return Object.entries(evidence).map(([key, raw]) => ({
    key,
    label: formatEvidenceLabel(key),
    value: formatEvidenceValue(key, raw),
  }));
}

const HTML_ESCAPE_MAP = {
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;",
};

export function escapeHtml(value) {
  if (value === null || value === undefined) {
    return "";
  }
  return String(value).replace(/[&<>"']/g, (ch) => HTML_ESCAPE_MAP[ch]);
}
