// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { esc, localizeText, failureHtml } from "../../shared/dom.js";
import { Api, failureMessage } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Project } from "../project/project.js";
import { Sbom } from "../topology/topology.js";
import { MainTab } from "../shell/shell.js";
import { Search } from "../search/search.js";
import { VersionDialogs, versionDeleteErrorKey, VERSION_DELETE_KEYS } from "./version-dialogs.js";
import { versionRowMenuButtonHtml, bindVersionRowMenus } from "./version-row-menu.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // VERSION HISTORY — list all stored versions for current project
    // ═══════════════════════════════════════════════════════════════════════════

    // The list endpoint returns every version at once (the pager is client-side),
    // so the count is the length of the whole list.
    export function historyCountKey(count) {
      return count === 1 ? "historyCountOne" : "historyCount";
    }

    // Markup of the card's message line (row report download, failed delete).
    // notice: { kind: "loading" | "info" | "error", key, text, args, reload } or
    // null; text: the service's own words for a failure (shown instead of the
    // key's sentence, and kept as they are on a language change).
    export function historyNoticeHtml(notice) {
      if (!notice) return "";
      const text = failureHtml(notice, { args: notice.args ?? [] });
      if (!notice.reload) return `<p class="status-msg status-msg-${notice.kind}">${text}</p>`;
      return `<div class="status-msg status-msg-error history-error">
          <span role="alert">${text}</span>
          <button type="button" class="control-secondary history-reload" data-i18n="reload">${esc(t("reload"))}</button>
        </div>`;
    }

    export const VersionHistory = {
      bind() {
        VersionDialogs.bind();
      },

      translate() {
        this._renderNotice();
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
      _notice: null,
      _downloading: false,
      _rowMenus: [],
      PAGE_SIZE: 10,

      // Card header: the version count (null hides it) and whether 「新增版本」 is usable.
      _setHeader(count, canAdd) {
        const countEl = document.getElementById("version-history-count");
        if (count) {
          localizeText(countEl, historyCountKey(count), count);
        } else {
          delete countEl.dataset.i18n;
          delete countEl.dataset.i18nArgs;
          countEl.textContent = "";
        }
        countEl.hidden = !count;
        document.getElementById("select-sbom-btn").disabled = !canAdd;
      },

      invalidate() {
        // The rename and delete dialogs belong to the project they were opened in.
        if (this._projectID !== null && this._projectID !== State.projectID) VersionDialogs.closeAll();
        this._listing.cancel();
        this._loadSeq++;
        this._projectID = null;
        this._setNotice(null);
        this._closeRowMenus();
        this._versions = [];
        this._setHeader(null, false);
        document.getElementById("version-history-list").innerHTML =
          `<p class="status-msg status-msg-loading" role="status" data-i18n="historyLoading">${t("historyLoading")}</p>`;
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
          if (this._listing.owns(request) && State.projectID === projectID) this._renderLoadError(container, failureMessage(e, "historyLoadError"));
        } finally {
          this._listing.finish(request);
        }
      },

      // A failed list keeps 「新增版本」 usable; 「重試」 loads the list again.
      _renderLoadError(container, failure) {
        this._setHeader(null, true);
        container.innerHTML = `<div class="status-msg status-msg-error history-error">
          ${failureHtml(failure, { attrs: ' role="alert"' })}
          <button type="button" class="control-secondary history-retry" data-i18n="retry">${t("retry")}</button>
        </div>`;
        container.querySelector(".history-retry")?.addEventListener("click", () => {
          // The button goes away with the message; keep focus in the card.
          document.getElementById("version-history-heading").focus();
          this.load();
        });
      },

      _render(container) {
        this._closeRowMenus();
        const projectID = this._projectID;
        const seq = this._loadSeq;
        const selection = Project._selectionGen;
        const ownsSelection = () => State.projectID === projectID &&
          Project._selectionGen === selection;
        const isCurrent = () => this._loadSeq === seq &&
          this._projectID === projectID && ownsSelection();
        const refreshIfSelected = () => {
          if (State.projectID === projectID &&
              Project.selectedID() === String(projectID)) this.refreshIfVisible();
        };
        const versions = this._versions;
        this._setHeader(versions.length, true);
        if (versions.length === 0) {
          container.innerHTML = `<p class="status-msg status-msg-info" data-i18n="historyEmpty">${t("historyEmpty")}</p>`;
          return;
        }

        const totalPages = Math.ceil(versions.length / this.PAGE_SIZE);
        const page = Math.min(this._page, totalPages - 1);
        const pageVersions = versions.slice(page * this.PAGE_SIZE, (page + 1) * this.PAGE_SIZE);

        const rows = pageVersions.map((v, index) => {
          const _d = new Date(v.created_at);
          const pad = n => String(n).padStart(2, "0");
          const date = `${_d.getFullYear()}/${pad(_d.getMonth()+1)}/${pad(_d.getDate())} ${pad(_d.getHours())}:${pad(_d.getMinutes())}:${pad(_d.getSeconds())}`;
          return `<tr class="history-row">
            <td class="history-version">${esc(v.version)}</td>
            <td class="history-created">${date}</td>
            <td class="history-actions">
              <div class="history-actions-group">
                <button class="control-secondary control-sm version-load-btn" aria-label="${esc(t("historyOpenVersion", v.version))}" data-version="${esc(v.version)}">${t("historyOpen")}</button>
                ${versionRowMenuButtonHtml(v.version, index)}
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

        const firstAction = () => container.querySelector(".version-load-btn") ??
          container.querySelector('[role="region"]') ?? document.getElementById("select-sbom-btn");
        const menuButtonFor = version =>
          Array.from(container.querySelectorAll(".version-menu-btn")).find(button => button.dataset.version === version);

        container.querySelectorAll(".version-load-btn").forEach(btn => {
          btn.addEventListener("click", () => {
            if (!isCurrent()) return;
            const version = btn.dataset.version;
            MainTab.show("analysis");
            Sbom.addTab(version, true);
            Sbom.focusActiveTab();
          });
        });

        const rename = async (oldName, newName) => {
          const json = await Api.renameSBOM(projectID, oldName, newName);
          const updatedName = json?.data?.version;
          if (!updatedName) return null;
          Search.refresh();
          if (ownsSelection()) Sbom.renameTab(oldName, updatedName);
          if (!isCurrent()) { refreshIfSelected(); return null; }
          const entry = this._versions.find(v => v.version === oldName);
          if (entry) entry.version = updatedName;
          if (this._notice?.reload) this._setNotice(null);
          this._render(container);
          return updatedName;
        };

        const remove = async version => {
          await Api.deleteSBOM(projectID, version);
          Search.refresh();
          if (ownsSelection()) Sbom.removeTab(version);
          if (!isCurrent()) { refreshIfSelected(); return; }
          // Remove from in-memory list and re-render without a network round-trip
          this._versions = this._versions.filter(v => v.version !== version);
          if (this._page >= Math.ceil(this._versions.length / this.PAGE_SIZE)) {
            this._page = Math.max(0, this._page - 1);
          }
          if (this._notice?.reload) this._setNotice(null);
          this._render(container);
        };

        // A failed delete is told in the card with 「重新載入」, which gets focus.
        const afterDelete = error => {
          if (!isCurrent()) return;
          if (!error) {
            firstAction().focus();
            return;
          }
          this._setNotice({ kind: "error", ...failureMessage(error, versionDeleteErrorKey(error), VERSION_DELETE_KEYS), reload: true });
          document.getElementById("version-history-notice")?.querySelector(".history-reload")?.focus();
        };

        const download = async version => {
          if (this._downloading) return;
          this._downloading = true;
          this._setNotice({ kind: "loading", key: "reportPreparing" });
          try {
            const report = await Sbom.fetchReport(projectID, version);
            if (!ownsSelection()) return;
            Sbom.saveReport(report);
            this._setNotice({ kind: "info", key: "reportDownloadStarted", args: [report.filename] });
          } catch (e) {
            if (ownsSelection()) this._setNotice({ kind: "error", ...failureMessage(e, "reportDownloadError") });
          } finally {
            this._downloading = false;
            // A row menu opened meanwhile shows 「下載」 as busy; it is free again.
            for (const menu of this._rowMenus ?? []) menu.refresh();
          }
        };

        this._rowMenus = bindVersionRowMenus(container, {
          state: () => ({ downloadBusy: this._downloading }),
          onChoose: (action, button) => {
            if (!isCurrent()) return;
            const version = button.dataset.version;
            if (action === "download") {
              download(version);
            } else if (action === "rename") {
              let renamed = null;
              VersionDialogs.openRename({
                current: version,
                returnFocus: button,
                submit: async name => { renamed = await rename(version, name); },
                successFocus: () => (renamed && menuButtonFor(renamed)) ?? document.getElementById("version-history-heading"),
                // The version was gone: show the list as it is now.
                onGone: () => {
                  if (!ownsSelection()) return;
                  document.getElementById("version-history-heading")?.focus();
                  this.load();
                },
              });
            } else if (action === "delete") {
              VersionDialogs.openDelete({
                version,
                returnFocus: button,
                submit: () => remove(version),
                onDone: afterDelete,
              });
            }
          },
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

      _closeRowMenus() {
        for (const menu of this._rowMenus) menu.close({ returnFocus: false });
        this._rowMenus = [];
      },

      // The card's message line: kept across paging and re-drawing, cleared when
      // the list loads again.
      _setNotice(notice) {
        this._notice = notice;
        this._renderNotice();
      },

      _renderNotice() {
        const box = document.getElementById("version-history-notice");
        if (!box) return;
        box.innerHTML = historyNoticeHtml(this._notice);
        box.querySelector?.(".history-reload")?.addEventListener("click", () => {
          // The button goes away with the message; keep focus in the card.
          document.getElementById("version-history-heading").focus();
          this.load();
        });
      },
    };
