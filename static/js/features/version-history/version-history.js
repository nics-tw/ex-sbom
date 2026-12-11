// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Project } from "../project/project.js";
import { Sbom } from "../topology/topology.js";
import { MainTab } from "../shell/shell.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // VERSION HISTORY — list all stored versions for current project
    // ═══════════════════════════════════════════════════════════════════════════
    export const VersionHistory = {
      translate() {
        if (this._projectID !== null && this._projectID === State.projectID) {
          const container = document.getElementById("version-history-list");
          const scrollLeft = container.querySelector(".history-scroll")?.scrollLeft;
          this._render(container);
          const region = container.querySelector(".history-scroll");
          if (region && scrollLeft !== undefined) region.scrollLeft = scrollLeft;
        }
      },

      refreshIfVisible() {
        if (!document.getElementById("panel-analysis").classList.contains("hidden")) this.load();
      },

      _listing: new RequestSlot(),
      _page: 0,
      _versions: [],
      _projectID: null,
      _loadSeq: 0,
      PAGE_SIZE: 10,

      invalidate() {
        this._listing.cancel();
        this._loadSeq++;
        this._projectID = null;
        this._versions = [];
        document.getElementById("version-history-list").innerHTML =
          `<p class="status-msg status-msg-loading" data-i18n="historyLoading">${t("historyLoading")}</p>`;
      },

      async load() {
        const container = document.getElementById("version-history-list");
        const projectID = State.projectID;
        this.invalidate();
        if (!projectID) {
          container.innerHTML = `<p class="status-msg status-msg-info" data-i18n="historyNoProject">${t("historyNoProject")}</p>`;
          return;
        }

        const request = this._listing.begin({ projectID });
        try {
          const json = await Api.listVersions(projectID, request.controller.signal);
          if (!this._listing.owns(request) || State.projectID !== projectID) return;
          this._projectID = projectID;
          this._versions = json.data ?? [];
          this._page = 0;
          this._render(container);
        } catch (e) {
          if (this._listing.owns(request) && State.projectID === projectID) {
            container.innerHTML = `<p class="status-msg status-msg-error" data-i18n="historyLoadError" data-i18n-args="${esc(JSON.stringify([e.message]))}">${t("historyLoadError", esc(e.message))}</p>`;
          }
        } finally {
          this._listing.finish(request);
        }
      },

      _render(container) {
        const projectID = this._projectID;
        const seq = this._loadSeq;
        const selection = Project._selectionGen;
        const ownsSelection = () => State.projectID === projectID &&
          Project._selectionGen === selection;
        const isCurrent = () => this._loadSeq === seq &&
          this._projectID === projectID && ownsSelection();
        const refreshIfSelected = () => {
          if (State.projectID === projectID &&
              document.getElementById("project-select").value === String(projectID)) this.refreshIfVisible();
        };
        const versions = this._versions;
        if (versions.length === 0) {
          container.innerHTML = `<p class="status-msg status-msg-info">${t("historyEmpty")}</p>`;
          return;
        }

        const totalPages = Math.ceil(versions.length / this.PAGE_SIZE);
        const page = Math.min(this._page, totalPages - 1);
        const pageVersions = versions.slice(page * this.PAGE_SIZE, (page + 1) * this.PAGE_SIZE);

        const rows = pageVersions.map(v => {
          const _d = new Date(v.created_at);
          const pad = n => String(n).padStart(2, "0");
          const date = `${_d.getFullYear()}/${pad(_d.getMonth()+1)}/${pad(_d.getDate())} ${pad(_d.getHours())}:${pad(_d.getMinutes())}:${pad(_d.getSeconds())}`;
          return `<tr class="history-row">
            <td class="history-version">${esc(v.version)}</td>
            <td class="history-created">${date}</td>
            <td class="history-actions">
              <div class="history-actions-group">
                <button class="control-secondary control-sm version-load-btn" aria-label="${esc(t("historyOpenVersion", v.version))}" data-version="${esc(v.version)}">${t("historyOpen")}</button>
                <button class="control-secondary control-sm version-rename-btn" aria-label="${esc(t("historyRenameVersion", v.version))}" data-version="${esc(v.version)}">${t("historyRename")}</button>
                <button class="control-danger control-sm version-delete-btn" aria-label="${esc(t("historyDeleteVersion", v.version))}" data-version="${esc(v.version)}">${t("historyDelete")}</button>
              </div>
            </td>
          </tr>`;
        }).join("");

        const pager = totalPages > 1 ? `
          <div class="history-pager">
            <button class="control-secondary control-sm pager-prev" aria-label="${t("historyPrev")}" ${page === 0 ? "disabled" : ""}><svg aria-hidden="true" focusable="false" class="pager-icon" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M7.5 2.5L4 6l3.5 3.5" /></svg><span>${t("historyPrev")}</span></button>
            <span class="history-pager-status">${page + 1} / ${totalPages}</span>
            <button class="control-secondary control-sm pager-next" aria-label="${t("historyNext")}" ${page >= totalPages - 1 ? "disabled" : ""}><span>${t("historyNext")}</span><svg aria-hidden="true" focusable="false" class="pager-icon" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 2.5L8 6l-3.5 3.5" /></svg></button>
          </div>` : "";

        container.innerHTML = `
          <div class="history-scroll" role="region" aria-labelledby="version-history-heading" tabindex="0">
          <table class="history-table">
            <thead>
              <tr>
                <th scope="col" class="history-th-version">${t("historyVersion")}</th>
                <th scope="col" class="history-th-created">${t("historyCreated")}</th>
                <th scope="col" class="history-th-actions"><span class="site-visually-hidden">${t("historyActions")}</span></th>
              </tr>
            </thead>
            <tbody>${rows}</tbody>
          </table></div>${pager}`;

        const scrollRegion = container.querySelector(".history-scroll");
        scrollRegion?.addEventListener("keydown", event => {
          if (event.target !== scrollRegion || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
          if (scrollRegion.scrollWidth <= scrollRegion.clientWidth) return;
          if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
          const direction = event.key === "ArrowRight" ? 1 : -1;
          const previous = scrollRegion.scrollLeft;
          scrollRegion.scrollLeft += direction * 40;
          if (scrollRegion.scrollLeft !== previous) event.preventDefault();
        });

        const restoreActionFocus = (selector, version) => {
          const controls = Array.from(container.querySelectorAll(selector));
          const target = controls.find(control => control.dataset.version === version) ??
            controls[0] ?? container.querySelector('[role="region"]') ??
            document.getElementById("select-sbom-btn");
          target.focus();
        };

        container.querySelectorAll(".version-load-btn").forEach(btn => {
          btn.addEventListener("click", () => {
            if (!isCurrent()) return;
            const version = btn.dataset.version;
            MainTab.show("analysis");
            Sbom.addTab(version, true);
            State.activeTab?.querySelector(".sbom-tab-label")?.focus();
          });
        });

        container.querySelectorAll(".version-rename-btn").forEach(btn => {
          btn.addEventListener("click", async () => {
            if (!isCurrent()) return;
            const oldName = btn.dataset.version;
            const newName = prompt(t("historyPrompt"), oldName);
            if (!newName || newName.trim() === oldName) return;
            try {
              const json = await Api.renameSBOM(projectID, oldName, newName.trim());
              const updatedName = json?.data?.version;
              if (!updatedName) return;
              if (ownsSelection()) Sbom.renameTab(oldName, updatedName);
              if (!isCurrent()) { refreshIfSelected(); return; }
              const entry = this._versions.find(v => v.version === oldName);
              if (entry) entry.version = updatedName;
              const hadFocus = document.activeElement === btn;
              this._render(container);
              if (hadFocus) restoreActionFocus(".version-rename-btn", updatedName);
            } catch (e) {
              if (isCurrent()) alert(t("historyRenameError", e.message));
            }
          });
        });

        container.querySelectorAll(".version-delete-btn").forEach(btn => {
          btn.addEventListener("click", async () => {
            if (!isCurrent()) return;
            const version = btn.dataset.version;
            if (!confirm(t("historyConfirm", version))) return;
            try {
              await Api.deleteSBOM(projectID, version);
              if (ownsSelection()) Sbom.removeTab(version);
              if (!isCurrent()) { refreshIfSelected(); return; }
              // Remove from in-memory list and re-render without a network round-trip
              this._versions = this._versions.filter(v => v.version !== version);
              if (this._page >= Math.ceil(this._versions.length / this.PAGE_SIZE)) {
                this._page = Math.max(0, this._page - 1);
              }
              const hadFocus = document.activeElement === btn;
              this._render(container);
              if (hadFocus) restoreActionFocus(".version-load-btn");
            } catch (e) {
              if (isCurrent()) alert(t("historyDeleteError", e.message));
            }
          });
        });

        container.querySelector(".pager-prev")?.addEventListener("click", () => {
          if (!isCurrent()) return;
          this._page--;
          this._render(container);
          (container.querySelector(".pager-prev:enabled") ?? container.querySelector(".pager-next:enabled"))?.focus();
        });
        container.querySelector(".pager-next")?.addEventListener("click", () => {
          if (!isCurrent()) return;
          this._page++;
          this._render(container);
          (container.querySelector(".pager-next:enabled") ?? container.querySelector(".pager-prev:enabled"))?.focus();
        });
      },
    };
