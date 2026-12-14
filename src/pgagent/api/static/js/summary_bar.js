import { fetchHealth, fetchSummary } from "./api.js";
import { buildSummaryViewModel, formatTimestamp } from "./formatters.js";

function setCardFields(cardId, { state, status, meta, modeBadge = undefined, percent = null }) {
  const card = document.getElementById(cardId);
  if (!card) {
    return;
  }
  card.dataset.state = state;

  const statusEl = card.querySelector('[data-field="status"]');
  if (statusEl) {
    statusEl.textContent = status;
  }

  const metaEl = card.querySelector('[data-field="meta"]');
  if (metaEl && meta !== undefined) {
    metaEl.textContent = meta;
    metaEl.title = meta;
  }

  const modeEl = card.querySelector('[data-field="mode"]');
  if (modeEl && modeBadge !== undefined) {
    if (modeBadge) {
      modeEl.textContent = modeBadge;
      modeEl.dataset.mode = modeBadge.toLowerCase();
      modeEl.hidden = false;
    } else {
      modeEl.hidden = true;
    }
  }

  const barEl = card.querySelector('[data-field="bar"]');
  if (barEl && percent !== null) {
    barEl.style.width = `${percent}%`;
  }
}

export function createSummaryBar({ onUpdate } = {}) {
  const overallPill = document.getElementById("overall-status-pill");
  const overallText = document.getElementById("overall-status-text");
  const updatedAtEl = document.getElementById("summary-updated-at");
  const errorEl = document.getElementById("summary-error");
  const navEscBadge = document.getElementById("nav-escalations-badge");
  const refreshBtn = document.getElementById("btn-refresh-summary");

  let inFlight = false;
  let lastViewModel = null;

  function render(vm, errors) {
    if (overallPill && overallText) {
      overallPill.className = `status-pill status-pill--${vm.overall.state}`;
      overallText.textContent = vm.overall.label;
    }

    setCardFields("summary-bluebox", vm.bluebox);
    setCardFields("summary-appdb", vm.appdb);
    setCardFields("summary-llm", vm.llm);
    setCardFields("summary-healer", vm.healer);
    setCardFields("summary-escalations", vm.escalations);
    setCardFields("summary-rate-limit", vm.rateLimit);

    if (navEscBadge) {
      if (vm.escalations.count > 0) {
        navEscBadge.textContent = String(vm.escalations.count);
        navEscBadge.hidden = false;
      } else {
        navEscBadge.hidden = true;
      }
    }

    if (updatedAtEl) {
      updatedAtEl.textContent = `Updated ${formatTimestamp(new Date())}`;
    }

    if (errorEl) {
      if (errors.length > 0) {
        errorEl.textContent = errors.join(" · ");
        errorEl.hidden = false;
      } else {
        errorEl.hidden = true;
        errorEl.textContent = "";
      }
    }
  }

  async function refresh() {
    if (inFlight) {
      return lastViewModel;
    }
    inFlight = true;
    if (refreshBtn) {
      refreshBtn.disabled = true;
      refreshBtn.textContent = "Refreshing…";
    }

    try {
      const [summaryRes, healthRes] = await Promise.allSettled([
        fetchSummary(),
        fetchHealth(),
      ]);

      const errors = [];
      const summary = summaryRes.status === "fulfilled" ? summaryRes.value : null;
      const health = healthRes.status === "fulfilled" ? healthRes.value : null;

      if (summaryRes.status === "rejected") {
        errors.push(`Summary endpoint unavailable: ${summaryRes.reason?.message || "unknown error"}`);
      }
      if (healthRes.status === "rejected") {
        errors.push(`Health endpoint unavailable: ${healthRes.reason?.message || "unknown error"}`);
      }

      const vm = buildSummaryViewModel(summary, health);
      lastViewModel = vm;
      render(vm, errors);
      if (typeof onUpdate === "function") {
        onUpdate(vm);
      }
      return vm;
    } finally {
      inFlight = false;
      if (refreshBtn) {
        refreshBtn.disabled = false;
        refreshBtn.textContent = "Refresh Status";
      }
    }
  }

  if (refreshBtn) {
    refreshBtn.addEventListener("click", () => {
      void refresh();
    });
  }

  return { refresh };
}
