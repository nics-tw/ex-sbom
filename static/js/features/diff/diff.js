// SPDX-License-Identifier: MIT

import { State, updateState } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { ResultView } from "../../shared/result-view.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // DIFF — modal with lazy creation and event delegation
    // ═══════════════════════════════════════════════════════════════════════════
    export const Diff = {
      _versions: new RequestSlot(),
      _comparison: new RequestSlot(),
      _displayed: null,

      translate() {
        const compare = document.getElementById("diff-compare-btn");
        if (!compare) return;
        document.getElementById("diff-label-a").textContent = t("diffSbomA");
        document.getElementById("diff-label-b").textContent = t("diffSbomB");
        compare.textContent = t("diffCompare");
        const swap = document.getElementById("diff-swap-btn");
        swap.title = t("diffSwap");
        swap.setAttribute("aria-label", t("diffSwap"));
        if (this._displayed) this._render(this._displayed, { preserveView: true });
        if (document.getElementById("diff-result").querySelector("[data-i18n='loading']")) {
          document.getElementById("diff-status").textContent = t("loading");
        }
      },

      _render(comparison, options) {
        this._displayed = comparison;
        updateState({ comparedPair: { a: comparison.a, b: comparison.b } });
        const result = document.getElementById("diff-result");
        ResultView.diff(result, comparison.data, comparison.a, comparison.b, options);
        document.getElementById("diff-status").textContent = result.firstElementChild?.textContent?.trim() ?? "";
      },

      cancel() {
        this._versions.cancel();
        this._comparison.cancel();
      },

      _showStatusError(key) {
        updateState({ comparedPair: null });
        const result = document.getElementById("diff-result");
        const message = document.createElement("p");
        message.className = "status-msg status-msg-error";
        message.setAttribute("aria-hidden", "true");
        localizeText(message, key);
        result.replaceChildren(message);
        localizeText(document.getElementById("diff-status"), key);
      },

      _selectionChanged() {
        this._displayed = null;
        updateState({ comparedPair: null });
        this._comparison.cancel();
        document.getElementById("diff-result").innerHTML = "";
        const status = document.getElementById("diff-status");
        delete status.dataset.i18n;
        status.textContent = "";
      },

      _swap() {
        const a = document.getElementById("diff-select-a");
        const b = document.getElementById("diff-select-b");
        if (!a || !b) return;
        [a.value, b.value] = [b.value, a.value];
        this._selectionChanged();
      },

      async _run() {
        const a = document.getElementById("diff-select-a").value;
        const b = document.getElementById("diff-select-b").value;
        const resultEl = document.getElementById("diff-result");
        this._displayed = null;
        updateState({ comparedPair: null });
        const status = document.getElementById("diff-status");

        if (!a || !b || a === b) {
          this._comparison.cancel();
          this._showStatusError("diffSelectBoth");
          return;
        }

        const pending = this._comparison.current;
        if (pending?.projectID === State.projectID && pending.a === a && pending.b === b) return;
        const req = this._comparison.begin({ projectID: State.projectID, a, b });
        const isCurrent = () =>
          this._comparison.owns(req) &&
          State.projectID === req.projectID &&
          document.getElementById("diff-select-a").value === req.a &&
          document.getElementById("diff-select-b").value === req.b;

        resultEl.innerHTML = `<p class="status-msg status-msg-loading" data-i18n="loading" aria-hidden="true">${t("loading")}</p>`;
        delete status.dataset.i18n;
        status.textContent = t("loading");

        try {
          const json = await Api.diff(req.projectID, a, b, req.controller.signal);
          if (!isCurrent()) return;
          this._render({ data: json.data, a, b });
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          status.textContent = "";
          resultEl.innerHTML = `<p role="alert" class="status-msg status-msg-error">${esc(e.message)}</p>`;
        } finally {
          this._comparison.finish(req);
        }
      },

      async openInPanel() {
        const panel = document.getElementById("panel-diff");

        if (!panel.querySelector("#diff-select-a")) {
          panel.innerHTML = `
            <div class="diff-controls">
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-a" for="diff-select-a"></label>
                <select id="diff-select-a" class="control-field diff-select"></select>
              </div>
              <button id="diff-swap-btn" type="button" class="control-secondary diff-swap" title="">
                <svg xmlns="http://www.w3.org/2000/svg" class="diff-swap-icon" aria-hidden="true" focusable="false" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                  <path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M8 7h12m0 0l-4-4m4 4l-4 4M16 17H4m0 0l4 4m-4-4l4-4" />
                </svg>
              </button>
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-b" for="diff-select-b"></label>
                <select id="diff-select-b" class="control-field diff-select"></select>
              </div>
              <button id="diff-compare-btn" class="control-primary diff-compare"></button>
            </div>
            <p id="diff-status" class="site-visually-hidden" role="status"></p>
            <div id="diff-result" class="diff-result"></div>`;

          document.getElementById("diff-compare-btn").addEventListener("click", () => this._run());
          document.getElementById("diff-swap-btn").addEventListener("click", () => this._swap());
          for (const id of ["diff-select-a", "diff-select-b"]) {
            document.getElementById(id).addEventListener("change", () => this._selectionChanged());
          }
          document.getElementById("diff-result").addEventListener("click", e => {
            const el = e.target.closest("[data-action='show-component']");
            if (!el) return;
            ComponentModal.show(el.dataset.sbom, el.dataset.component, el);
          });
        }

        const selects = ["diff-select-a", "diff-select-b"].map(id => document.getElementById(id));
        const compare = document.getElementById("diff-compare-btn");
        const swap = document.getElementById("diff-swap-btn");
        this._selectionChanged();
        this.translate();
        for (const select of selects) {
          select.innerHTML = "";
          select.disabled = true;
        }
        compare.disabled = true;
        swap.disabled = true;

        const request = this._versions.begin({ projectID: State.projectID });
        const isCurrent = () => this._versions.owns(request) && State.projectID === request.projectID;
        try {
          if (!request.projectID) return;
          const json = await Api.listVersions(request.projectID, request.controller.signal);
          if (!isCurrent()) return;
          const versions = (json.data ?? []).map(v => v.version);
          const options = versions.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
          selects.forEach((select, i) => {
            select.innerHTML = options;
            if (versions[i]) select.value = versions[i];
            select.disabled = versions.length === 0;
          });
          compare.disabled = versions.length < 2;
          swap.disabled = versions.length < 2;
        } catch {
          if (isCurrent()) this._showStatusError("diffVersionsFailed");
        } finally {
          this._versions.finish(request);
        }
      },

    };
