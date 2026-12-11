// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SBOM — file upload, tabs, topology rendering, delete, report download
    // ═══════════════════════════════════════════════════════════════════════════
    export const Sbom = {
      _topology: new RequestSlot(),

      reset() {
        document.getElementById("file-tabs").innerHTML = "";
        State.uploadedFiles.clear();
        this._clearActiveTab();
      },

      _clearActiveTab() {
        this._topology.cancel();
        State.activeTab = null;
        document.getElementById("tab-content").innerHTML =
          `<div id="no-tabs-message" class="status-msg status-msg-info" data-i18n="noFilesUploaded">${t("noFilesUploaded")}</div>`;
      },

      // autoSelect=true: also select+fetch the tab (default for user-uploaded files).
      // autoSelect=false: only create the tab element (used on project load to avoid N fetches).
      addTab(fileName, autoSelect = true) {
        const tabsContainer = document.getElementById("file-tabs");
        const noMsg = document.getElementById("no-tabs-message");
        if (noMsg) noMsg.style.display = "none";

        if (State.uploadedFiles.has(fileName)) {
          const existing = Array.from(tabsContainer.children).find(el => el.dataset.version === fileName);
          if (existing) this.selectTab(existing);
          return;
        }

        State.uploadedFiles.add(fileName);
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
        label.setAttribute("aria-controls", "tab-content");
        label.setAttribute("aria-pressed", "false");
        label.addEventListener("click", () => this.selectTab(tab));
        label.className = "sbom-tab-label";
        label.textContent = fileName;

        const closeBtn = document.createElement("button");
        closeBtn.type = "button";
        closeBtn.setAttribute("aria-label", t("closeVersion", fileName));
        closeBtn.className = "sbom-tab-close";
        closeBtn.innerHTML = `<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="sbom-tab-close-icon" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round">
          <path d="M3 3l6 6M9 3l-6 6" />
        </svg>`;
        closeBtn.addEventListener("click", e => {
          e.stopPropagation();
          const keyboardFocus = document.activeElement === closeBtn;
          this.removeTab(tab.dataset.version);
          if (keyboardFocus) (State.activeTab?.querySelector(".sbom-tab-label") ?? tabsContainer.querySelector(".sbom-tab-label") ?? document.getElementById("select-sbom-btn")).focus();
        });

        tab.appendChild(fileIcon);
        tab.appendChild(label);
        tab.appendChild(closeBtn);
        tabsContainer.appendChild(tab);
        if (autoSelect) this.selectTab(tab);
      },

      selectTab(tabEl) {
        const previous = State.activeTab;
        previous?.classList.remove("tab-active");
        previous?.querySelector(".sbom-tab-label")?.setAttribute("aria-pressed", "false");
        tabEl.querySelector(".sbom-tab-label")?.setAttribute("aria-pressed", "true");
        tabEl.classList.add("tab-active");
        State.activeTab = tabEl;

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

        content.innerHTML = "";
        content.appendChild(header);
        const topology = document.createElement("div");
        topology.id = "active-topology";
        topology.appendChild(loading);
        content.appendChild(topology);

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
          const response = await Api.getReport(projectID, version, State.language);
          if (!response.ok || response.headers.get("Content-Type")?.split(";")[0] !== "application/pdf") {
            throw new Error("PDF report unavailable");
          }
          const filename = this._reportFilename(response.headers.get("Content-Disposition"));
          const pdf = await response.blob();
          if (!isCurrent()) return;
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
          status.className = "report-status status-msg status-msg-info";
          localizeText(status, "reportDownloadStarted", filename);
        } catch {
          if (isCurrent()) {
            status.className = "report-status status-msg status-msg-error";
            localizeText(status, "reportDownloadError");
          }
        } finally {
          button.removeAttribute("aria-disabled");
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

        const container = document.createElement("div");
        container.className = "topology-groups";

        const sorted = [...data].sort((a, b) => a.level - b.level);
        if (sorted.length === 0) {
          const empty = document.createElement("div");
          empty.className = "status-msg status-msg-info";
          localizeText(empty, "noTopologyData");
          container.appendChild(empty);
        } else {
          sorted.forEach(level => container.appendChild(this._buildLevelPanel(level, fileName)));
        }
        content.appendChild(container);
      },

      _buildLevelPanel(level, fileName) {
        const panel = document.createElement("div");
        panel.className = "topology-group";

        const header = document.createElement("button");
        header.type = "button";
        header.className = "topology-group-header";
        header.setAttribute("aria-expanded", "true");
        header.setAttribute("aria-controls", `topology-level-${level.level}`);

        const titleEl = document.createElement("span");
        titleEl.className = "topology-group-title";
        titleEl.id = `topology-level-title-${level.level}`;
        const levelName = document.createElement("span");
        levelName.className = "topology-group-name";
        const description = document.createElement("span");
        description.className = "topology-group-desc";
        if (level.level === 0) {
          localizeText(levelName, "rootLevel");
          localizeText(description, "topLevelDependencies");
        } else {
          localizeText(levelName, "level", level.level);
          localizeText(description, "componentsCount", level.components.length);
        }
        titleEl.append(levelName, " ", description);

        const right = document.createElement("span");
        right.className = "topology-group-count";

        const badge = document.createElement("span");
        if (level.total_vulns > 0) {
          localizeText(badge, "vulnerabilities", level.total_vulns);
        } else {
          localizeText(badge, "noVulnerabilities");
        }

        const foldIcon = document.createElement("span");
        foldIcon.className = "topology-chevron";
        foldIcon.setAttribute("aria-hidden", "true");
        foldIcon.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4.5 2.5L8 6l-3.5 3.5" />
        </svg>`;

        right.appendChild(badge);
        header.appendChild(foldIcon);
        header.appendChild(titleEl);
        header.appendChild(right);
        panel.appendChild(header);

        const list = document.createElement("div");
        list.id = `topology-level-${level.level}`;
        list.className = "topology-group-body";

        if (level.components.length === 0) {
          const msg = document.createElement("div");
          msg.className = "status-msg status-msg-info topology-message";
          localizeText(msg, "noComponents");
          list.appendChild(msg);
        } else {
          const openComponent = (comp, trigger) => ComponentModal.show(fileName, comp, trigger);
          list.appendChild(this._buildTopologyList(level, level.components.slice(0, 10), openComponent));

          if (level.components.length > 10) {
            const additional = document.createElement("div");
            additional.id = `topology-level-more-${level.level}`;
            additional.className = "topology-more-list";
            additional.hidden = true;

            const more = document.createElement("button");
            more.type = "button";
            more.className = "topology-more";
            more.id = `topology-level-toggle-${level.level}`;
            more.setAttribute("aria-controls", additional.id);
            more.setAttribute("aria-labelledby", `${more.id} ${titleEl.id}`);
            const updateMore = expanded => {
              if (expanded) {
                additional.appendChild(this._buildTopologyList(level, level.components.slice(10), openComponent));
              } else {
                additional.replaceChildren();
              }
              additional.hidden = !expanded;
              more.setAttribute("aria-expanded", String(expanded));
              if (expanded) localizeText(more, "showLess");
              else localizeText(more, "showAll", level.components.length);
            };
            updateMore(false);
            more.addEventListener("click", () => {
              const expand = additional.hidden;
              updateMore(expand);
              if (expand) {
                // The toggle now sits below the revealed rows, so move focus
                // to the first of them instead of leaving it past the list.
                additional.querySelector(".topology-row")?.focus();
              } else {
                // The toggle jumps up when the rows go away; keep it in view.
                more.scrollIntoView({ block: "nearest" });
              }
            });
            list.append(additional, more);
          }
        }

        header.addEventListener("click", () => {
          list.hidden = !list.hidden;
          header.setAttribute("aria-expanded", String(!list.hidden));
        });

        panel.appendChild(list);
        return panel;
      },

      _buildTopologyList(level, components, openComponent) {
        const list = document.createElement("ul");
        list.setAttribute("role", "list");
        list.className = "topology-list";
        const vulnerable = new Set(level.components_with_vuln ?? []);
        const vulnerableDependencies = new Set(level.components_with_vuln_dep ?? []);

        for (const component of components) {
          const item = document.createElement("li");
          item.className = "topology-item";
          const button = document.createElement("button");
          button.type = "button";
          button.className = "topology-row";
          button.setAttribute("aria-haspopup", "dialog");
          button.textContent = component;
          if (vulnerable.has(component) || vulnerableDependencies.has(component)) {
            const direct = vulnerable.has(component);
            const status = document.createElement("span");
            status.className = direct ? "topology-status topology-status-direct" : "topology-status topology-status-dependency";
            localizeText(status, direct ? "topologyVulnerableComponent" : "topologyVulnerableDependency");
            button.appendChild(status);
          }
          button.addEventListener("click", () => openComponent(component, button));
          item.appendChild(button);
          list.appendChild(item);
        }
        return list;
      },

      renameTab(oldVersion, newVersion) {
        const tabsContainer = document.getElementById("file-tabs");
        const tabEl = Array.from(tabsContainer.children).find(el => el.dataset.version === oldVersion);
        if (!tabEl) return;
        tabEl.dataset.version = newVersion;
        const label = tabEl.querySelector(".sbom-tab-label");
        if (label) label.textContent = newVersion;
        tabEl.querySelector(".sbom-tab-close")?.setAttribute("aria-label", t("closeVersion", newVersion));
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
        State.uploadedFiles.delete(version);
        const wasActive = State.activeTab === tabEl;
        tabsContainer.removeChild(tabEl);
        if (wasActive) {
          const next = tabsContainer.querySelector("div");
          if (next) {
            this.selectTab(next);
          } else {
            this._clearActiveTab();
          }
        }
      },

      translate() {
        for (const tab of document.getElementById("file-tabs").children) {
          tab.querySelector(".sbom-tab-close")?.setAttribute("aria-label", t("closeVersion", tab.dataset.version));
        }
      },
    };
