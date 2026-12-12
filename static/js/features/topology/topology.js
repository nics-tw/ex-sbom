// SPDX-License-Identifier: MIT

import { State, updateState } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { ComponentDrawer } from "../component-dialog/component-dialog.js";
import { TabBar, tabAfterClose } from "./tab-bar.js";
import { defaultFilter, prepareLevels, isFiltering, buildFilterBar, showNoMatch } from "./topology-filter.js";
import { buildLevelPanel, buildRows } from "./topology-list.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SBOM — version tabs, topology rendering, filters, details drawer, report download
    // ═══════════════════════════════════════════════════════════════════════════
    export const Sbom = {
      _topology: new RequestSlot(),
      // Filter of each open version tab, kept while the tab is open.
      _filters: new Map(),

      bindTabBar() {
        TabBar.bind({
          onSelectHistory: () => this.selectHistory(),
          onClose: version => {
            this.removeTab(version);
            this.focusActiveTab();
          },
        });
      },

      reset() {
        document.getElementById("file-tabs").innerHTML = "";
        State.uploadedFiles.clear();
        this._filters.clear();
        this.selectHistory();
      },

      // Selects the fixed version history tab; no version panel stays loaded.
      selectHistory() {
        this._topology.cancel();
        ComponentDrawer.close({ restoreFocus: false });
        document.getElementById("tab-content").innerHTML = "";
        TabBar.select(null);
        updateState({ activeTab: null });
      },

      focusActiveTab() {
        (State.activeTab?.querySelector(".sbom-tab-label") ?? document.getElementById("history-tab"))?.focus();
      },

      // autoSelect=true: also select+fetch the tab (default for user-uploaded files).
      // autoSelect=false: only create the tab element (used on project load to avoid N fetches).
      addTab(fileName, autoSelect = true) {
        const tabsContainer = document.getElementById("file-tabs");

        if (State.uploadedFiles.has(fileName)) {
          const existing = Array.from(tabsContainer.children).find(el => el.dataset.version === fileName);
          if (existing) this.selectTab(existing);
          return;
        }

        State.uploadedFiles.add(fileName);
        const tab = TabBar.create(fileName, {
          onSelect: () => this.selectTab(tab),
          onClose: () => this.removeTab(tab.dataset.version),
          onFocusAfterClose: () => this.focusActiveTab(),
        });
        tabsContainer.appendChild(tab);
        if (autoSelect) this.selectTab(tab);
        else TabBar.updateScrollButtons();
      },

      selectTab(tabEl) {
        ComponentDrawer.close({ restoreFocus: false });
        TabBar.select(tabEl);
        updateState({ activeTab: tabEl });

        const fileName = tabEl.dataset.version;
        const content = document.getElementById("tab-content");

        // Build header with buttons programmatically (no inline onclick)
        const header = document.createElement("div");
        header.className = "version-bar";

        const title = document.createElement("h2");
        title.className = "version-title";
        title.textContent = fileName;

        const btnGroup = document.createElement("div");
        btnGroup.className = "version-bar-actions";

        const downloadBtn = document.createElement("button");
        downloadBtn.className = "control-primary";
        downloadBtn.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="control-icon" focusable="false" viewBox="0 0 20 20" fill="currentColor">
          <path fill-rule="evenodd" d="M3 17a1 1 0 011-1h12a1 1 0 110 2H4a1 1 0 01-1-1zm3.293-7.707a1 1 0 011.414 0L9 10.586V3a1 1 0 112 0v7.586l1.293-1.293a1 1 0 111.414 1.414l-3 3a1 1 0 01-1.414 0l-3-3a1 1 0 010-1.414z" clip-rule="evenodd" />
        </svg><span data-i18n="downloadReport">${t("downloadReport")}</span>`;
        const status = document.createElement("span");
        status.className = "report-status";
        status.setAttribute("role", "status");
        status.setAttribute("aria-atomic", "true");
        downloadBtn.addEventListener("click", () => this.downloadReport(fileName, downloadBtn, status));
        btnGroup.append(downloadBtn);
        header.appendChild(title);
        header.appendChild(btnGroup);
        header.appendChild(status);

        const loading = document.createElement("p");
        loading.className = "status-msg status-msg-loading";
        localizeText(loading, "loadingTopology");

        // The list pane (title row, filters, groups); the details drawer opens beside it.
        content.innerHTML = "";
        const workspace = document.createElement("div");
        workspace.id = "topology-workspace";
        workspace.className = "topology-workspace";
        const pane = document.createElement("div");
        pane.className = "topology-pane";
        pane.appendChild(header);
        const topology = document.createElement("div");
        topology.id = "active-topology";
        topology.appendChild(loading);
        pane.appendChild(topology);
        workspace.appendChild(pane);
        content.appendChild(workspace);

        this.fetchTopology(fileName);
      },

      async downloadReport(version, button, status) {
        const projectID = State.projectID;
        const isCurrent = () => State.projectID === projectID && State.activeTab?.dataset.version === version && button.isConnected;
        if (button.getAttribute("aria-disabled") === "true") return;
        button.setAttribute("aria-disabled", "true");
        status.className = "report-status status-msg status-msg-loading";
        localizeText(status, "reportPreparing");
        try {
          const report = await this.fetchReport(projectID, version);
          if (!isCurrent()) return;
          this.saveReport(report);
          status.className = "report-status status-msg status-msg-info";
          localizeText(status, "reportDownloadStarted", report.filename);
        } catch {
          if (isCurrent()) {
            status.className = "report-status status-msg status-msg-error";
            localizeText(status, "reportDownloadError");
          }
        } finally {
          button.removeAttribute("aria-disabled");
        }
      },

      // Asks the server for a version's PDF report (the version tab and the
      // version history row make the same request) and returns { filename, pdf };
      // throws when no PDF came back.
      async fetchReport(projectID, version) {
        const response = await Api.getReport(projectID, version, State.language);
        if (!response.ok || response.headers.get("Content-Type")?.split(";")[0] !== "application/pdf") {
          throw new Error("PDF report unavailable");
        }
        const filename = this._reportFilename(response.headers.get("Content-Disposition"));
        const pdf = await response.blob();
        return { filename, pdf };
      },

      // Hands a fetched report to the browser's downloads.
      saveReport({ filename, pdf }) {
        const url = URL.createObjectURL(pdf);
        try {
          const link = document.createElement("a");
          link.href = url;
          link.download = filename;
          link.click();
        } finally {
          // Give the browser time to start reading the download.
          setTimeout(() => URL.revokeObjectURL(url), 30_000);
        }
      },

      _reportFilename(disposition) {
        if (!disposition) return "sbom_report.pdf";
        const encoded = disposition.match(/;\s*filename\*=UTF-8''([^;]+)/i);
        if (encoded) {
          try {
            return decodeURIComponent(encoded[1]);
          } catch {
            return "sbom_report.pdf";
          }
        }
        const filename = disposition.match(/;\s*filename=(?:"([^"]+)"|([^;]+))/i);
        return filename?.[1] || filename?.[2] || "sbom_report.pdf";
      },

      async fetchTopology(fileName) {
        const req = this._topology.begin({ projectID: State.projectID, tab: State.activeTab, fileName });
        const isCurrent = () => this._topology.owns(req) &&
          State.projectID === req.projectID &&
          State.activeTab === req.tab && req.tab?.dataset.version === req.fileName;

        const content = document.getElementById("active-topology");
        try {
          const json = await Api.getTopology(req.projectID, fileName, req.controller.signal);
          if (!isCurrent()) return;
          if (!json.data) throw new Error("No topology data");
          this._renderTopology(json.data, fileName, content);
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          console.error("Topology error:", e);
          content.innerHTML = "";
          const errEl = document.createElement("div");
          errEl.className = "status-msg status-msg-error";
          errEl.setAttribute("role", "alert");
          errEl.innerHTML = `<div class="status-msg-body"><div class="status-msg-title" data-i18n="failedToLoadTopology">${t("failedToLoadTopology")}</div>
            <div class="status-msg-detail">${esc(e.message) || t("unknownError")}</div></div>`;
          content.appendChild(errEl);
        } finally {
          this._topology.finish(req);
        }
      },

      _renderTopology(data, fileName, content) {
        content.innerHTML = "";
        const levels = prepareLevels(data);
        if (levels.length === 0) {
          const container = document.createElement("div");
          container.className = "topology-groups";
          const empty = document.createElement("div");
          empty.className = "status-msg status-msg-info";
          localizeText(empty, "noTopologyData");
          container.appendChild(empty);
          content.appendChild(container);
          return;
        }

        const tab = State.activeTab;
        if (!this._filters.has(tab)) this._filters.set(tab, defaultFilter());
        const filter = this._filters.get(tab);
        if (!levels.some(level => String(level.level) === filter.level)) filter.level = "all";

        // The row whose details are open in the drawer (one per rendered list).
        const selection = { level: null, component: null, button: null };
        const host = document.getElementById("topology-workspace");
        const row = {
          isSelected: (level, component) => selection.level === level.level && selection.component === component,
          built: button => { selection.button = button; },
          open: (component, button, level) => {
            selection.button?.removeAttribute("aria-current");
            Object.assign(selection, { level: level.level, component, button });
            button.setAttribute("aria-current", "true");
            ComponentDrawer.show({
              host, sbomName: fileName, component,
              onClose: ({ restoreFocus }) => {
                const target = selection.button;
                target?.removeAttribute("aria-current");
                Object.assign(selection, { level: null, component: null, button: null });
                if (!restoreFocus) return;
                // Back to the row; when the filter or a folded group hides it, to the name filter.
                if (target?.isConnected && target.getClientRects().length) target.focus({ preventScroll: true });
                else document.getElementById("topology-filter-name")?.focus({ preventScroll: true });
              },
            });
          },
        };

        // Announces the no-match message (a live region without the status role:
        // the report status keeps that role in this panel).
        const status = document.createElement("p");
        status.setAttribute("aria-live", "polite");
        const groups = document.createElement("div");
        groups.className = "topology-groups";
        const panels = levels.map(level => buildLevelPanel(level, row));
        for (const panel of panels) groups.appendChild(panel.element);
        const apply = () => {
          const filtering = isFiltering(filter);
          let shown = 0;
          for (const panel of panels) if (panel.refresh(filter, filtering)) shown++;
          showNoMatch(status, shown === 0);
        };
        const bar = buildFilterBar(levels, filter, change => {
          Object.assign(filter, change);
          apply();
        });
        apply();
        content.append(bar, status, groups);
      },

      // Rows of a level for the import preview; openComponent(component, button).
      _buildTopologyList(level, components, openComponent) {
        return buildRows(level, components, { open: openComponent, isSelected: () => false, built() {} });
      },

      renameTab(oldVersion, newVersion) {
        const tabsContainer = document.getElementById("file-tabs");
        const tabEl = Array.from(tabsContainer.children).find(el => el.dataset.version === oldVersion);
        if (!tabEl) return;
        tabEl.dataset.version = newVersion;
        const label = tabEl.querySelector(".sbom-tab-label");
        if (label) label.textContent = newVersion;
        tabEl.querySelector(".sbom-tab-close")?.setAttribute("title", t("closeVersion", newVersion));
        if (State.uploadedFiles.has(oldVersion)) {
          State.uploadedFiles.delete(oldVersion);
          State.uploadedFiles.add(newVersion);
        }
        if (State.activeTab === tabEl) this.selectTab(tabEl);
      },

      removeTab(version) {
        const tabsContainer = document.getElementById("file-tabs");
        const tabEl = Array.from(tabsContainer.children).find(el => el.dataset.version === version);
        if (!tabEl) return;
        const tabs = Array.from(tabsContainer.children);
        const selected = tabAfterClose(tabs, tabEl, State.activeTab);
        State.uploadedFiles.delete(version);
        this._filters.delete(tabEl);
        tabsContainer.removeChild(tabEl);
        if (selected === State.activeTab) TabBar.updateScrollButtons();
        else if (selected) this.selectTab(selected);
        else this.selectHistory();
      },

      translate() {
        for (const tab of document.getElementById("file-tabs").children) {
          tab.querySelector(".sbom-tab-close")?.setAttribute("title", t("closeVersion", tab.dataset.version));
        }
        ComponentDrawer.translate();
      },
    };
