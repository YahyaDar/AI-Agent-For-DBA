import { fetchChecks } from "./api.js";
import {
  SEVERITY_ORDER,
  escapeHtml,
  formatEvidenceEntries,
  formatFindingType,
  formatTimestamp,
  groupAndFilterFindings,
  normalizeSeverity,
} from "./formatters.js";

const AUTO_REFRESH_MS = 15_000;

export function createDashboard() {
  const findingsTotalEl = document.getElementById("overview-findings-total");
  const severityBreakdownEl = document.getElementById("overview-severity-breakdown");
  const tierBreakdownEl = document.getElementById("overview-tier-breakdown");
  const verdictsBreakdownEl = document.getElementById("overview-verdicts-breakdown");
  const configListEl = document.getElementById("overview-config-list");

  const checksTotalBadge = document.getElementById("checks-total-badge");
  const checksUpdatedAt = document.getElementById("checks-updated-at");
  const checksErrorEl = document.getElementById("checks-error");
  const checksListEl = document.getElementById("checks-list");
  const refreshBtn = document.getElementById("btn-refresh-checks");
  const autoRefreshCheckbox = document.getElementById("checks-autorefresh");
  const filterContainer = document.getElementById("checks-severity-filters");
  const searchInput = document.getElementById("checks-search");

  let latestFindings = [];
  let hasLoadedOnce = false;
  let activeSeverity = "all";
  let searchQuery = "";
  let inFlight = false;
  let autoTimerId = null;

  function renderSummaryOverview(vm) {
    if (!vm) {
      return;
    }

    const af = vm.activeFindings;
    if (findingsTotalEl) {
      findingsTotalEl.textContent = af ? String(af.total) : "—";
    }
    if (severityBreakdownEl) {
      if (af?.by_severity) {
        severityBreakdownEl.innerHTML = [
          `<span class="metric-pill metric-pill--critical">Critical <strong>${escapeHtml(af.by_severity.critical)}</strong></span>`,
          `<span class="metric-pill metric-pill--warning">Warning <strong>${escapeHtml(af.by_severity.warning)}</strong></span>`,
          `<span class="metric-pill metric-pill--info">Info <strong>${escapeHtml(af.by_severity.info)}</strong></span>`,
        ].join("");
      } else {
        severityBreakdownEl.innerHTML = `<span class="muted">Unavailable</span>`;
      }
    }
    if (tierBreakdownEl) {
      if (af?.by_tier) {
        tierBreakdownEl.innerHTML = [
          `<span>Risk Tiers:</span>`,
          `<span class="tier-chip">Low <strong>${escapeHtml(af.by_tier.low)}</strong></span>`,
          `<span class="tier-chip">Medium <strong>${escapeHtml(af.by_tier.medium)}</strong></span>`,
          `<span class="tier-chip">High <strong>${escapeHtml(af.by_tier.high)}</strong></span>`,
        ].join("");
      } else {
        tierBreakdownEl.textContent = "";
      }
    }

    const rv = vm.recentVerdicts;
    if (verdictsBreakdownEl) {
      if (rv) {
        verdictsBreakdownEl.innerHTML = [
          `<span class="metric-pill metric-pill--allow">Allow <strong>${escapeHtml(rv.allow)}</strong></span>`,
          `<span class="metric-pill metric-pill--deny">Deny <strong>${escapeHtml(rv.deny)}</strong></span>`,
          `<span class="metric-pill metric-pill--escalate">Escalate <strong>${escapeHtml(rv.escalate)}</strong></span>`,
        ].join("");
      } else {
        verdictsBreakdownEl.innerHTML = `<span class="muted">Unavailable</span>`;
      }
    }

    if (configListEl) {
      if (vm.config) {
        const cfg = vm.config;
        const rows = [
          ["Default Mode", cfg.dry_run ? "Dry-Run" : "Live"],
          ["Cooldown", `${cfg.cooldown_s}s`],
          ["Rate Limit", `${cfg.max_actions_per_hour}/hr`],
          ["Copilot Samples", `${cfg.copilot_samples} (≥ ${Math.round(cfg.copilot_confidence_threshold * 100)}%)`],
          ["RAG Top-K", String(cfg.copilot_rag_top_k)],
        ];
        configListEl.innerHTML = rows
          .map(
            ([label, value]) =>
              `<div class="config-dl__item"><dt>${escapeHtml(label)}</dt><dd class="mono">${escapeHtml(value)}</dd></div>`,
          )
          .join("");
      } else {
        configListEl.innerHTML = `<div class="muted">Runtime config unavailable</div>`;
      }
    }
  }

  function renderFindingCard(finding) {
    const severity = normalizeSeverity(finding?.severity);
    const typeLabel = formatFindingType(finding?.type);
    const evidenceEntries = formatEvidenceEntries(finding?.evidence);
    const rawJson = JSON.stringify(finding?.evidence ?? {}, null, 2);

    const metricsHtml =
      evidenceEntries.length > 0
        ? `<dl class="evidence-grid">${evidenceEntries
            .map(
              (entry) => `
              <div class="evidence-item">
                <dt class="evidence-item__label">${escapeHtml(entry.label)}</dt>
                <dd class="evidence-item__value mono">${escapeHtml(entry.value)}</dd>
              </div>`,
            )
            .join("")}</dl>`
        : `<p class="muted">No evidence metrics attached.</p>`;

    return `
      <article class="finding-card finding-card--${escapeHtml(severity)}">
        <div class="finding-card__header">
          <div class="finding-card__identity">
            <span class="severity-badge severity-badge--${escapeHtml(severity)}">${escapeHtml(severity)}</span>
            <h4 class="finding-card__title">${escapeHtml(typeLabel)}</h4>
            <span class="code-chip">${escapeHtml(finding?.type || "unknown")}</span>
          </div>
          <div class="finding-card__meta">
            <span class="finding-target mono" title="Target resource">${escapeHtml(finding?.target || "—")}</span>
            <span class="meta-timestamp">${escapeHtml(formatTimestamp(finding?.detected_at))}</span>
          </div>
        </div>
        ${metricsHtml}
        <details class="raw-evidence">
          <summary>Raw evidence JSON</summary>
          <pre class="code-block mono">${escapeHtml(rawJson)}</pre>
        </details>
      </article>
    `;
  }

  function renderChecks() {
    const { counts, totalVisible, groups } = groupAndFilterFindings(latestFindings, {
      severity: activeSeverity,
      query: searchQuery,
    });

    if (checksTotalBadge) {
      checksTotalBadge.textContent = String(counts.all);
    }

    if (filterContainer) {
      for (const key of ["all", ...SEVERITY_ORDER]) {
        const countEl = filterContainer.querySelector(`[data-count="${key}"]`);
        if (countEl) {
          countEl.textContent = String(counts[key]);
        }
      }
    }

    if (!checksListEl || !hasLoadedOnce) {
      return;
    }

    if (counts.all === 0) {
      checksListEl.innerHTML = `
        <div class="empty-state empty-state--ok">
          <strong>All checks clear</strong>
          <p>0 active Findings detected on Monitored Target.</p>
        </div>
      `;
      return;
    }

    if (totalVisible === 0) {
      checksListEl.innerHTML = `
        <div class="empty-state">
          <strong>No Findings match the current filter</strong>
          <p>Showing 0 of ${escapeHtml(counts.all)} active Findings.</p>
          <button type="button" class="btn btn--ghost btn--sm" data-action="clear-filters">Clear filters</button>
        </div>
      `;
      const clearBtn = checksListEl.querySelector('[data-action="clear-filters"]');
      if (clearBtn) {
        clearBtn.addEventListener("click", () => {
          activeSeverity = "all";
          searchQuery = "";
          if (searchInput) {
            searchInput.value = "";
          }
          syncFilterButtons();
          renderChecks();
        });
      }
      return;
    }

    checksListEl.innerHTML = groups
      .map(
        (group) => `
        <section class="severity-group" aria-label="${escapeHtml(group.label)} findings">
          <header class="severity-group__header">
            <span class="severity-badge severity-badge--${escapeHtml(group.severity)}">${escapeHtml(group.label)}</span>
            <span class="severity-group__count">${escapeHtml(group.items.length)} finding${group.items.length === 1 ? "" : "s"}</span>
          </header>
          <div class="severity-group__items">
            ${group.items.map(renderFindingCard).join("")}
          </div>
        </section>
      `,
      )
      .join("");
  }

  function syncFilterButtons() {
    if (!filterContainer) {
      return;
    }
    for (const btn of filterContainer.querySelectorAll("[data-severity]")) {
      btn.classList.toggle("is-active", btn.dataset.severity === activeSeverity);
    }
  }

  async function refreshChecks() {
    if (inFlight) {
      return;
    }
    inFlight = true;
    if (refreshBtn) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Refreshing…";
    }

    try {
      const findings = await fetchChecks();
      latestFindings = Array.isArray(findings) ? findings : [];
      hasLoadedOnce = true;

      if (checksErrorEl) {
        checksErrorEl.hidden = true;
        checksErrorEl.textContent = "";
      }
      if (checksUpdatedAt) {
        checksUpdatedAt.textContent = `Checked ${formatTimestamp(new Date())}`;
      }
      renderChecks();
    } catch (err) {
      if (checksErrorEl) {
        checksErrorEl.textContent = `Live checks failed: ${err?.message || "unable to query Monitored Target"}`;
        checksErrorEl.hidden = false;
      }
      if (!hasLoadedOnce && checksListEl) {
        checksListEl.innerHTML = `
          <div class="empty-state empty-state--error">
            <strong>Unable to fetch live checks</strong>
            <p>Verify Monitored Target connectivity and click Refresh Checks.</p>
          </div>
        `;
      }
    } finally {
      inFlight = false;
      if (refreshBtn) {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "Refresh Checks";
      }
    }
  }

  function setAutoRefresh(enabled) {
    if (autoTimerId !== null) {
      window.clearInterval(autoTimerId);
      autoTimerId = null;
    }
    if (enabled) {
      autoTimerId = window.setInterval(() => {
        if (!document.hidden) {
          void refreshChecks();
        }
      }, AUTO_REFRESH_MS);
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      void refreshChecks();
    });
  }

  if (autoRefreshCheckbox) {
    autoRefreshCheckbox.addEventListener("change", () => {
      setAutoRefresh(autoRefreshCheckbox.checked);
    });
  }

  if (filterContainer) {
    filterContainer.addEventListener("click", (event) => {
      const btn = event.target.closest("[data-severity]");
      if (!btn) {
        return;
      }
      activeSeverity = btn.dataset.severity || "all";
      syncFilterButtons();
      renderChecks();
    });
  }

  if (searchInput) {
    searchInput.addEventListener("input", () => {
      searchQuery = searchInput.value;
      renderChecks();
    });
  }

  window.addEventListener("beforeunload", () => {
    setAutoRefresh(false);
  });

  return {
    refreshChecks,
    renderSummaryOverview,
  };
}
