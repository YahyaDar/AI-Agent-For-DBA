import { createDashboard } from "./dashboard.js";
import { createRouter } from "./router.js";
import { createSummaryBar } from "./summary_bar.js";

const SUMMARY_POLL_MS = 30_000;

function updatePlaceholderSnapshots(vm) {
  if (!vm) {
    return;
  }
  const healerSlot = document.querySelector('[data-slot="healer-snapshot"]');
  if (healerSlot) {
    const mode = vm.healer.modeBadge ? ` (${vm.healer.modeBadge})` : "";
    healerSlot.textContent = `Current Healer state: ${vm.healer.status}${mode} — ${vm.healer.meta}`;
  }
  const copilotSlot = document.querySelector('[data-slot="copilot-snapshot"]');
  if (copilotSlot) {
    copilotSlot.textContent = `Open escalations: ${vm.escalations.status} · Advisory LLM: ${vm.llm.status} (${vm.llm.meta})`;
  }
  const auditSlot = document.querySelector('[data-slot="audit-snapshot"]');
  if (auditSlot) {
    if (vm.recentVerdicts) {
      const { allow, deny, escalate } = vm.recentVerdicts;
      auditSlot.textContent = `Last 24h verdicts: ${allow} allow, ${deny} deny, ${escalate} escalate`;
    } else {
      auditSlot.textContent = "Last 24h verdicts unavailable (Agent Store disconnected)";
    }
  }
}

async function bootstrap() {
  const router = createRouter();
  const dashboard = createDashboard();
  const summaryBar = createSummaryBar({
    onUpdate(vm) {
      dashboard.renderSummaryOverview(vm);
      updatePlaceholderSnapshots(vm);
    },
  });

  router.start();

  // Fetch /checks before /summary on initial load so both don't race stateful checks
  await dashboard.refreshChecks();
  await summaryBar.refresh();

  const summaryTimerId = window.setInterval(() => {
    if (!document.hidden) {
      void summaryBar.refresh();
    }
  }, SUMMARY_POLL_MS);

  window.addEventListener("beforeunload", () => {
    window.clearInterval(summaryTimerId);
  });
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => void bootstrap(), { once: true });
} else {
  void bootstrap();
}
