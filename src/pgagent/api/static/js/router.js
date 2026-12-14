const DEFAULT_TAB = "dashboard";

export function createRouter() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"][data-tab]'));
  const panels = Array.from(document.querySelectorAll('[role="tabpanel"][data-panel]'));
  const validTabs = new Set(tabs.map((el) => el.dataset.tab));
  let activeTab = DEFAULT_TAB;

  function resolveInitialTab() {
    const hashTab = window.location.hash.replace(/^#/, "").trim();
    if (hashTab && validTabs.has(hashTab)) {
      return hashTab;
    }
    return validTabs.has(DEFAULT_TAB) ? DEFAULT_TAB : tabs[0]?.dataset.tab || DEFAULT_TAB;
  }

  function applyTab(tabId, { updateHash = true, focusTab = false } = {}) {
    const target = validTabs.has(tabId) ? tabId : DEFAULT_TAB;
    activeTab = target;

    for (const tab of tabs) {
      const isSelected = tab.dataset.tab === target;
      tab.setAttribute("aria-selected", String(isSelected));
      tab.tabIndex = isSelected ? 0 : -1;
      if (isSelected && focusTab) {
        tab.focus();
      }
    }

    for (const panel of panels) {
      panel.hidden = panel.dataset.panel !== target;
    }

    if (updateHash) {
      const desiredHash = `#${target}`;
      if (window.location.hash !== desiredHash) {
        window.history.replaceState(null, "", desiredHash);
      }
    }
  }

  for (const tab of tabs) {
    tab.addEventListener("click", () => {
      applyTab(tab.dataset.tab);
    });

    tab.addEventListener("keydown", (event) => {
      const currentIndex = tabs.indexOf(tab);
      let nextIndex = null;
      if (event.key === "ArrowRight") {
        nextIndex = (currentIndex + 1) % tabs.length;
      } else if (event.key === "ArrowLeft") {
        nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
      } else if (event.key === "Home") {
        nextIndex = 0;
      } else if (event.key === "End") {
        nextIndex = tabs.length - 1;
      }

      if (nextIndex !== null) {
        event.preventDefault();
        applyTab(tabs[nextIndex].dataset.tab, { focusTab: true });
      }
    });
  }

  for (const trigger of document.querySelectorAll("[data-jump-tab]")) {
    trigger.addEventListener("click", () => {
      const target = trigger.dataset.jumpTab;
      if (target && validTabs.has(target)) {
        applyTab(target);
      }
    });
  }

  window.addEventListener("hashchange", () => {
    const hashTab = window.location.hash.replace(/^#/, "").trim();
    if (hashTab && validTabs.has(hashTab) && hashTab !== activeTab) {
      applyTab(hashTab, { updateHash: false });
    }
  });

  function start() {
    applyTab(resolveInitialTab(), { updateHash: false });
  }

  return { start };
}
