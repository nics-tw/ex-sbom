// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { _getVulnDepPaths } from "../../shared/format.js";
import { Api, failureMessage } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { detailsHtml, detailsErrorHtml, pathsHtml, bindDetails, captureDetailsState, restoreDetailsState, openSingleFinding, shownVersion } from "./component-details.js";

    // Both requests of the details; a failed path request is told apart from
    // "no paths" (the paths section then offers 「重試」). failure / pathsFailed:
    // the message of a failed request ({ text, key }, failureMessage) or none.
    async function fetchDetails(projectID, sbomName, component, signal) {
      const [compRes, pathsRes] = await Promise.all([
        Api.getComponent(projectID, sbomName, component, signal).then(res => ({ res }), error => ({ error })),
        Api.getVulnDep(projectID, sbomName, component, signal).then(res => ({ res }), error => ({ error })),
      ]);
      const data = compRes.res?.data || null;
      return {
        data,
        failure: data ? null : failureMessage(compRes.error, "componentLoadError"),
        paths: pathsRes.res?.data || [],
        pathsFailed: pathsRes.error ? failureMessage(pathsRes.error, "pathsLoadError") : false,
      };
    }

    // The error thrown when the details cannot be shown, carrying their message.
    function detailsError(failure) {
      return Object.assign(new Error("component details unavailable"), { failure });
    }
    const failureOf = error => error?.failure ?? { text: "", key: "componentLoadError" };

    // 「重試」 in the paths section: only the paths are requested again; the
    // section shows "loading", then the paths or the failure; focus stays in
    // the section (its heading). isCurrent() says whether the view still shows.
    async function retryPaths(body, view, prefix, isCurrent) {
      const section = () => body.querySelector(".cd-paths");
      const show = html => {
        const old = section();
        if (!old) return;
        const holder = document.createElement("div");
        holder.innerHTML = html;
        old.replaceWith(...holder.childNodes);
      };
      const projectID = State.projectID;
      show(pathsHtml([], prefix, { loading: true }));
      document.getElementById(`${prefix}paths-heading`)?.focus({ preventScroll: true });
      const res = await Api.getVulnDep(projectID, view.sbomName, view.component).then(r => ({ r }), error => ({ error }));
      if (!isCurrent() || State.projectID !== projectID) return;
      view.paths = res.r?.data || [];
      view.pathsFailed = res.error ? failureMessage(res.error, "pathsLoadError") : false;
      // No path after all: the section goes, as when there was never one.
      // Focus follows the new section only while it is still in these details
      // (it was on the heading that got replaced); typing elsewhere is left alone.
      const elsewhere = document.activeElement && document.activeElement !== document.body && !body.contains(document.activeElement);
      show(pathsHtml(view.paths, prefix, { failed: view.pathsFailed }));
      if (!elsewhere) (document.getElementById(`${prefix}paths-heading`) || body).focus({ preventScroll: true });
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPONENT MODAL — the centred dialog (compare, search, import preview)
    // ═══════════════════════════════════════════════════════════════════════════
    export const ComponentModal = {
      _details: new RequestSlot(),
      // { sbomName, component, data, paths, pathsFailed } of a loaded component.
      _view: null,
      _onClose: null,
      _ensureModal() {
        if (document.getElementById("component-modal")) return;
        const modal = document.createElement("dialog");
        modal.id = "component-modal";
        modal.setAttribute("aria-labelledby", "component-modal-title");
        modal.className = "component-dialog";
        modal.innerHTML = `
          <div class="component-dialog-frame">
            <div class="component-dialog-header">
              <h2 class="component-dialog-title" id="component-modal-title"></h2>
              <button type="button" id="component-modal-close" class="component-dialog-close" autofocus>
                <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="component-dialog-close-icon" fill="none" viewBox="0 0 14 14" stroke="currentColor">
                  <path stroke-linecap="round" stroke-width="1.5" d="M3 11 11 3M3 3l8 8" />
                </svg>
              </button>
            </div>
            <p class="site-visually-hidden" role="status" id="component-modal-status"></p>
            <div class="component-dialog-body" id="component-modal-content"
                 role="region" aria-labelledby="component-modal-title" tabindex="0"></div>
            <div class="component-dialog-footer hidden" id="component-modal-footer">
              <button type="button" id="component-modal-back" class="control-secondary"></button>
            </div>
          </div>`;
        document.body.appendChild(modal);

        document.getElementById("component-modal-close").addEventListener("click", () => this.close());
        document.getElementById("component-modal-back").addEventListener("click", () => this.close());
        modal.addEventListener("cancel", event => {
          event.preventDefault();
          this.close();
        });

        const body = document.getElementById("component-modal-content");
        bindDetails(body, {
          retryDetails: () => {
            const view = this._view;
            if (view) this.show(view.sbomName, view.component, this._trigger);
          },
          retryPaths: () => {
            const view = this._view;
            if (view?.data) retryPaths(body, view, "", () => this._view === view && Boolean(document.getElementById("component-modal")?.open));
          },
        });
      },

      // footer: the 「返回預覽結果」 row of details opened from the import preview.
      // title: [main text, gap, bracket part] (drawerTitleParts / previewTitleParts).
      _open(title, trigger, { footer = false } = {}) {
        const modal = document.getElementById("component-modal");
        const closeButton = document.getElementById("component-modal-close");
        closeButton.setAttribute("aria-label", t("close"));
        renderTitle(document.getElementById("component-modal-title"), title);
        document.getElementById("component-modal-status").textContent = "";
        document.getElementById("component-modal-footer")?.classList.toggle("hidden", !footer);
        const back = document.getElementById("component-modal-back");
        if (back) back.textContent = t("backToPreview");
        if (!modal.open) {
          this._trigger = trigger;
          this._projectId = State.projectID;
          modal.showModal();
        }
        closeButton.focus({ preventScroll: true });
        return modal;
      },

      close() {
        this._details.cancel();
        this._view = null;
        const modal = document.getElementById("component-modal");
        if (!modal?.open) return;
        modal.close();
        // The opener (the import preview) comes back before focus returns to it.
        const onClose = this._onClose;
        this._onClose = null;
        onClose?.();
        const trigger = this._trigger;
        this._trigger = null;
        if (this._projectId === State.projectID && trigger?.isConnected && trigger.getClientRects().length) {
          trigger.focus({ preventScroll: true });
        } else {
          // The trigger is gone or no longer shown (another width, a result list
          // that closed): the project switcher, or where it is not on screen
          // (phone width) the sidebar button.
          const shown = element => Boolean(element?.getClientRects?.().length);
          const fallback = document.querySelector("dialog[open] button[autofocus]") ||
            ["project-menu-btn", "sidebar-toggle"].map(id => document.getElementById(id)).find(shown) ||
            document.getElementById("main-content");
          fallback?.focus({ preventScroll: true });
        }
      },

      // onClose runs when the dialog closes, before focus returns to the trigger
      // (a search result: the panel shows itself again).
      async show(sbomName, component, trigger = document.activeElement, { onClose } = {}) {
        this._ensureModal();
        const req = this._details.begin({ projectID: State.projectID, sbomName, component });
        const view = { sbomName, component, data: null, paths: [], pathsFailed: false };
        this._view = view;
        const opening = !document.getElementById("component-modal")?.open;
        const modal = this._open(drawerTitleParts(component, sbomName, ""), trigger);
        if (opening) this._onClose = onClose || null;
        const isCurrent = () => this._details.owns(req) &&
          State.projectID === req.projectID &&
          modal.open;
        const status = document.getElementById("component-modal-status");
        status.textContent = t("loading");
        document.getElementById("component-modal-content").innerHTML = `
          <p class="status-msg status-msg-loading" data-i18n="loading">${t("loading")}</p>`;

        try {
          const result = await fetchDetails(req.projectID, sbomName, component, req.controller.signal);
          if (!isCurrent()) return;
          if (!result.data) throw detailsError(result.failure);
          Object.assign(view, result);
          renderTitle(document.getElementById("component-modal-title"), drawerTitleParts(component, sbomName, shownVersion(view.data)));
          this._renderDetails(view.data, view.paths, { pathsFailed: view.pathsFailed });
          status.textContent = t("componentLoaded");
        } catch (e) {
          if (!isCurrent()) return;
          const failure = failureOf(e);
          status.textContent = failure.text || t(failure.key, ...(failure.args ?? []));
          document.getElementById("component-modal-content").innerHTML = detailsErrorHtml(failure);
        } finally {
          this._details.finish(req);
        }
      },

      // Details from the import preview, built from the preview's data. onClose
      // runs when they close (the preview shows itself again); the footer offers
      // 「返回預覽結果」.
      // fileName: the chosen file's name, shown in the title 「（預覽：檔名 · 版本）」.
      showFromLocal(compKey, compInfo, bomResult, trigger = document.activeElement, { onClose, fileName = "" } = {}) {
        this._ensureModal();
        // Local render must not be overwritten by a late in-flight response
        this._details.cancel();
        this._view = null;
        this._open(previewTitleParts(compInfo.name || compKey, fileName, shownVersion(compInfo)), trigger, { footer: Boolean(onClose) });
        this._onClose = onClose || null;

        // Compute vuln dep paths from local dependency map
        const vulnComps = Object.entries(bomResult.ComponentInfo || {})
          .filter(([, info]) => (info.vuln_number || 0) > 0)
          .map(([k]) => k);
        const paths = _getVulnDepPaths(compKey, vulnComps, bomResult.Dependency || {});

        this._renderDetails(previewComponent(compKey, compInfo, bomResult), paths);
      },

      _renderDetails(comp, vulnDepPaths = [], options = {}) {
        const body = document.getElementById("component-modal-content");
        body.innerHTML = detailsHtml(comp, vulnDepPaths, "", options);
        openSingleFinding(body);
      },
    };

    // The details data of a preview component, in the shape the details API
    // returns: the fields the details show, passed through from the preview.
    export function previewComponent(compKey, compInfo = {}, bomResult = {}) {
      return {
        name: compInfo.name || compKey,
        version: compInfo.version,
        effective_version: compInfo.effective_version,
        vulns: compInfo.vulns || [],
        licences: compInfo.licences,
        remediation: compInfo.remediation,
        lev_archive_status: bomResult?.report_source?.lev_archive_status,
        query_status: compInfo.query_status,
        query_reason: compInfo.query_reason,
      };
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPONENT DRAWER — the same details beside the topology list of a version
    // tab. Beside the list it is a non-modal dialog (the list stays usable); where
    // the list would be left too narrow (always at phone width) it is a modal
    // full-screen sheet over the list. The topology hands over the element to
    // place it in and is told when it closes.
    // ═══════════════════════════════════════════════════════════════════════════

    // The list keeps at least this width beside the drawer.
    const LIST_MIN_WIDTH = 360;

    // How the drawer shows in `host` (the element it is placed in):
    // - "beside": the drawer column (--drawer-width) leaves the list its minimum;
    // - "sheet": it does not;
    // - "hidden": the view is not shown. A drawer there is never modal, because a
    //   modal dialog would make the view that is shown inert.
    // Without layout (no sizes to read) the drawer opens beside the list.
    // The width counts as if the page had no scrollbar: the drawer beside the
    // list can make the page long enough to get one, and a mode that followed
    // those few pixels would flip back and forth without end.
    export function drawerMode(host) {
      const width = host?.clientWidth;
      if (typeof width !== "number") return "beside";
      if (!host.getClientRects?.().length) return "hidden";
      const column = parseFloat(globalThis.getComputedStyle?.(host).getPropertyValue("--drawer-width")) || 0;
      const root = globalThis.document?.documentElement;
      const scrollbar = root && typeof globalThis.innerWidth === "number" ? Math.max(0, globalThis.innerWidth - root.clientWidth) : 0;
      return width + scrollbar - column < LIST_MIN_WIDTH ? "sheet" : "beside";
    }

    // The drawer title: component, then the SBOM version and, once the details
    // arrived, the component version. Returns [main text, gap, bracket part].
    export function drawerTitleParts(component, sbomName, version) {
      return [
        t("componentDetailsFor", component),
        t("titleGap"),
        version ? t("drawerTitleVersion", sbomName, version) : t("drawerTitleSbom", sbomName),
      ];
    }

    // The centred dialog's title for details opened from the import preview:
    // the chosen file instead of a saved version.
    export function previewTitleParts(component, fileName, version) {
      if (!fileName) return [t("componentDetailsFor", component), "", ""];
      return [
        t("componentDetailsFor", component),
        t("titleGap"),
        version ? t("previewTitleVersion", fileName, version) : t("previewTitleFile", fileName),
      ];
    }

    // Puts [main, gap, bracket] into a title element; the bracket part moves to
    // the next line as a whole.
    function renderTitle(title, [main, gap, bracket]) {
      if (!bracket) {
        title.textContent = main;
        title.removeAttribute("aria-label");
        return;
      }
      const part = document.createElement("span");
      part.className = "component-dialog-title-version";
      part.textContent = bracket;
      title.replaceChildren(main, gap, part);
      // The bracket part is an inline block, which would put an extra space in
      // the computed name; the name is given as written.
      title.setAttribute("aria-label", main + gap + bracket);
    }

    export const ComponentDrawer = {
      _details: new RequestSlot(),
      _element: null,
      // { sbomName, component, version, data, paths, failed, onClose } while open.
      _view: null,

      _ensure(host) {
        let drawer = this._element;
        if (!drawer) {
          drawer = document.createElement("dialog");
          drawer.id = "component-drawer";
          drawer.className = "component-drawer";
          drawer.setAttribute("aria-labelledby", "component-drawer-title");
          drawer.innerHTML = `
            <div class="component-dialog-frame">
              <div class="component-dialog-header">
                <h2 class="component-dialog-title" id="component-drawer-title"></h2>
                <button type="button" id="component-drawer-close" class="component-dialog-close">
                  <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="component-dialog-close-icon" fill="none" viewBox="0 0 14 14" stroke="currentColor">
                    <path stroke-linecap="round" stroke-width="1.5" d="M3 11 11 3M3 3l8 8" />
                  </svg>
                </button>
              </div>
              <p class="site-visually-hidden" role="status" id="component-drawer-status"></p>
              <div class="component-dialog-body" id="component-drawer-content"
                   role="region" aria-labelledby="component-drawer-title" tabindex="0"></div>
            </div>`;
          host.appendChild(drawer);
          this._element = drawer;
          document.getElementById("component-drawer-close").addEventListener("click", () => this.close());
          // Esc: the sheet gets "cancel"; beside the list the dialog is not modal.
          drawer.addEventListener("cancel", event => {
            event.preventDefault();
            this.close();
          });
          drawer.addEventListener("keydown", event => {
            if (event.key !== "Escape" || event.defaultPrevented) return;
            event.preventDefault();
            this.close();
          });
          const body = document.getElementById("component-drawer-content");
          bindDetails(body, {
            retryDetails: () => {
              const view = this._view;
              if (view) this.show({ host: drawer.parentNode, sbomName: view.sbomName, component: view.component, onClose: view.onClose });
            },
            retryPaths: () => {
              const view = this._view;
              if (view?.data) retryPaths(body, view, "drawer-", () => this._view === view && drawer.open);
            },
          });
        } else if (drawer.parentNode !== host) {
          host.appendChild(drawer);
        }
        this._watch(host);
        return drawer;
      },

      // The host's size follows the window, the sidebar and whether its view is
      // shown; each change may call for the other mode.
      _watch(host) {
        if (this._watched === host || !globalThis.ResizeObserver) return;
        this._sizes ??= new ResizeObserver(() => this._changeMode());
        this._sizes.disconnect();
        this._sizes.observe(host);
        this._watched = host;
      },

      _isModal(drawer) {
        return Boolean(drawer.matches?.(":modal"));
      },

      // Opens beside the list or as the sheet, whichever the host has room for.
      _open(drawer) {
        const sheet = drawerMode(drawer.parentNode) === "sheet";
        if (drawer.open && this._isModal(drawer) === sheet) return;
        if (drawer.open) drawer.close();
        if (sheet) drawer.showModal();
        else drawer.show();
      },

      // The host's size changed while open: same content, other mode if needed.
      _changeMode() {
        const drawer = this._element;
        if (!drawer?.open || !this._view) return;
        if (this._isModal(drawer) === (drawerMode(drawer.parentNode) === "sheet")) return;
        const body = document.getElementById("component-drawer-content");
        const focused = drawer.contains(document.activeElement) ? document.activeElement : null;
        const scroll = body.scrollTop;
        this._open(drawer);
        body.scrollTop = scroll;
        focused?.focus({ preventScroll: true });
      },

      isOpen() {
        return Boolean(this._element?.open && this._view);
      },

      async show({ host, sbomName, component, onClose }) {
        const drawer = this._ensure(host);
        const req = this._details.begin({ projectID: State.projectID, sbomName, component });
        const view = { sbomName, component, version: "", data: null, paths: [], pathsFailed: false, failed: false, onClose };
        this._view = view;
        const closeButton = document.getElementById("component-drawer-close");
        const status = document.getElementById("component-drawer-status");
        const body = document.getElementById("component-drawer-content");
        closeButton.setAttribute("aria-label", t("close"));
        this._renderTitle();
        status.textContent = t("loading");
        body.innerHTML = `<p class="status-msg status-msg-loading" data-i18n="loading">${t("loading")}</p>`;
        body.scrollTop = 0;
        this._open(drawer);
        closeButton.focus({ preventScroll: true });
        const isCurrent = () => this._details.owns(req) && this._view === view &&
          State.projectID === req.projectID && drawer.open;

        try {
          const result = await fetchDetails(req.projectID, sbomName, component, req.controller.signal);
          if (!isCurrent()) return;
          if (!result.data) throw detailsError(result.failure);
          Object.assign(view, result);
          view.version = shownVersion(result.data);
          this._renderTitle();
          body.innerHTML = detailsHtml(view.data, view.paths, "drawer-", { pathsFailed: view.pathsFailed });
          openSingleFinding(body);
          status.textContent = t("componentLoaded");
        } catch (e) {
          if (!isCurrent()) return;
          // The message is kept for a language change (the service's text stays).
          view.failed = failureOf(e);
          status.textContent = view.failed.text || t(view.failed.key, ...(view.failed.args ?? []));
          body.innerHTML = this._errorHtml(view.failed);
        } finally {
          this._details.finish(req);
        }
      },

      _errorHtml(failure) {
        return detailsErrorHtml(failure);
      },

      _renderTitle() {
        const { component, sbomName, version } = this._view;
        renderTitle(document.getElementById("component-drawer-title"), drawerTitleParts(component, sbomName, version));
      },

      // restoreFocus=false when the caller moves focus itself (tab switch, project switch).
      close({ restoreFocus = true } = {}) {
        this._details.cancel();
        const view = this._view;
        this._view = null;
        if (this._element?.open) this._element.close();
        view?.onClose?.({ restoreFocus });
      },

      // Language change: the title and the loaded details again in the new
      // language, keeping open vulnerabilities, the scroll position and focus.
      translate() {
        const view = this._view;
        if (!view || !this._element?.open) return;
        document.getElementById("component-drawer-close").setAttribute("aria-label", t("close"));
        this._renderTitle();
        const body = document.getElementById("component-drawer-content");
        if (view.failed) {
          body.innerHTML = this._errorHtml(view.failed);
          return;
        }
        if (!view.data) return;
        const opened = captureDetailsState(body);
        const focusInside = body.contains(document.activeElement);
        const focusedVuln = focusInside ? document.activeElement.closest?.("[data-vuln-id]")?.dataset.vulnId : null;
        const scroll = body.scrollTop;
        body.innerHTML = detailsHtml(view.data, view.paths, "drawer-", { pathsFailed: view.pathsFailed });
        restoreDetailsState(body, opened);
        body.scrollTop = scroll;
        if (focusedVuln != null) body.querySelector(`[data-vuln-id="${focusedVuln}"]`)?.focus({ preventScroll: true });
        else if (focusInside) body.focus({ preventScroll: true });
      },
    };
