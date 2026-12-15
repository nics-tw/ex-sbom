// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // TAB BAR — the fixed version history tab, then one tab per opened version.
    // Keyboard: arrows, Home and End move focus; Enter or Space selects (manual
    // activation, because a version panel loads over the network); Delete closes
    // the focused version tab. Only the selected tab is in the Tab order.
    // ═══════════════════════════════════════════════════════════════════════════

    // The version selected after `closed` is closed: unchanged when another tab was
    // closed, otherwise the tab to its left; null means the version history tab.
    export function tabAfterClose(versions, closed, selected) {
      if (closed !== selected) return selected;
      const index = versions.indexOf(closed);
      return index > 0 ? versions[index - 1] : null;
    }

    // Index of the tab a key moves focus to, or -1 for other keys. Arrows wrap.
    export function tabKeyTarget(key, index, count) {
      if (key === "ArrowRight") return (index + 1) % count;
      if (key === "ArrowLeft") return (index - 1 + count) % count;
      if (key === "Home") return 0;
      if (key === "End") return count - 1;
      return -1;
    }

    export const TabBar = {
      _count: 0,

      // One version tab: the tab itself and a close button beside it.
      create(fileName, { onSelect, onClose, onFocusAfterClose }) {
        const tab = document.createElement("div");
        tab.className = "sbom-tab";
        tab.dataset.version = fileName;

        const fileIcon = document.createElement("span");
        fileIcon.className = "sbom-tab-icon";
        fileIcon.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M4 4a2 2 0 012-2h4.586A2 2 0 0112 2.586L15.414 6A2 2 0 0116 7.414V16a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" clip-rule="evenodd" />
        </svg>`;

        const label = document.createElement("button");
        label.type = "button";
        label.id = `analysis-tab-${++this._count}`;
        label.setAttribute("role", "tab");
        label.setAttribute("aria-controls", "tab-content");
        label.setAttribute("aria-selected", "false");
        label.setAttribute("tabindex", "-1");
        label.setAttribute("aria-describedby", "analysis-tab-close-hint");
        label.setAttribute("aria-keyshortcuts", "Delete");
        label.addEventListener("click", onSelect);
        label.className = "sbom-tab-label";
        label.textContent = fileName;

        // A pointer target only: a tab list holds tabs, and Delete closes the
        // focused tab from the keyboard.
        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.setAttribute("tabindex", "-1");
        closeBtn.setAttribute("aria-hidden", "true");
        closeBtn.setAttribute("title", t("closeVersion", fileName));
        closeBtn.className = "sbom-tab-close";
        closeBtn.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="sbom-tab-close-icon" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round">
          <path d="M3 3l6 6M9 3l-6 6" />
        </svg>`;
        closeBtn.addEventListener("click", e => {
          e.stopPropagation();
          const hadFocus = tab.contains?.(document.activeElement);
          onClose();
          if (hadFocus) onFocusAfterClose();
        });

        tab.appendChild(fileIcon);
        tab.appendChild(label);
        tab.appendChild(closeBtn);
        return tab;
      },

      // The tab elements in order: the version history tab, then the version tabs.
      tabs() {
        const history = document.getElementById("history-tab");
        const versions = document.getElementById("file-tabs").querySelectorAll?.(".sbom-tab-label") ?? [];
        return [history, ...versions];
      },

      // Marks one tab selected (null = the version history tab) and shows its panel.
      select(tabEl) {
        const history = document.getElementById("history-tab");
        for (const tab of Array.from(document.getElementById("file-tabs").children ?? [])) {
          const selected = tab === tabEl;
          tab.classList.toggle("tab-active", selected);
          const label = tab.querySelector(".sbom-tab-label");
          label?.setAttribute("aria-selected", String(selected));
          label?.setAttribute("tabindex", selected ? "0" : "-1");
        }
        history?.setAttribute("aria-selected", String(!tabEl));
        history?.setAttribute("tabindex", tabEl ? "-1" : "0");
        const content = document.getElementById("tab-content");
        content.hidden = !tabEl;
        const label = tabEl?.querySelector(".sbom-tab-label");
        if (label?.id) content.setAttribute("aria-labelledby", label.id);
        document.getElementById("history-panel").hidden = Boolean(tabEl);
        this.reveal(label ?? history);
      },

      // Scrolls a tab into the visible part of the tab scroller. scrollIntoView is
      // not used: it would also move the browser's starting point for Tab.
      reveal(tab) {
        const scroller = document.getElementById("analysis-tabs");
        const box = (tab?.closest?.(".sbom-tab") ?? tab)?.getBoundingClientRect?.();
        const view = scroller?.getBoundingClientRect?.();
        if (box && view) {
          const ring = 4; // focus ring: 2px wide, 2px away
          if (box.left - ring < view.left) scroller.scrollLeft -= view.left - box.left + ring;
          else if (box.right + ring > view.right) scroller.scrollLeft += box.right - view.right + ring;
        }
        this.updateScrollButtons();
      },

      // The chevron buttons appear only while tabs are cut off on their side.
      updateScrollButtons() {
        const scroller = document.getElementById("analysis-tabs");
        const prev = document.getElementById("analysis-tabs-prev");
        const next = document.getElementById("analysis-tabs-next");
        if (!scroller || !prev || !next) return;
        const { scrollLeft = 0, scrollWidth = 0, clientWidth = 0 } = scroller;
        prev.hidden = !(scrollLeft > 1);
        next.hidden = !(scrollLeft + clientWidth < scrollWidth - 1);
      },

      bind({ onSelectHistory, onClose }) {
        const scroller = document.getElementById("analysis-tabs");
        document.getElementById("history-tab").addEventListener("click", onSelectHistory);
        scroller.addEventListener("keydown", event => {
          if (event.altKey || event.ctrlKey || event.metaKey) return;
          const tabs = this.tabs();
          const index = tabs.indexOf(event.target);
          if (index < 0) return;
          if (event.key === "Delete") {
            if (index === 0) return;
            event.preventDefault();
            onClose(event.target.closest(".sbom-tab").dataset.version);
            return;
          }
          const target = tabKeyTarget(event.key, index, tabs.length);
          if (target < 0 || event.shiftKey) return;
          event.preventDefault();
          tabs[target].focus();
          this.reveal(tabs[target]);
        });
        scroller.addEventListener("scroll", () => this.updateScrollButtons());
        window.addEventListener?.("resize", () => this.updateScrollButtons());
        // The bar also changes size without the window doing so: the view is
        // shown again after a resize, the sidebar is collapsed or expanded.
        // The update waits for the next frame: showing or hiding a button
        // resizes the bar that is being observed.
        if (globalThis.ResizeObserver) {
          new ResizeObserver(() => requestAnimationFrame(() => this.updateScrollButtons())).observe(scroller);
        }
        for (const [id, direction] of [["analysis-tabs-prev", -1], ["analysis-tabs-next", 1]]) {
          document.getElementById(id).addEventListener("click", () => {
            scroller.scrollBy?.({ left: direction * scroller.clientWidth * 0.8, behavior: "smooth" });
          });
        }
      },
    };
