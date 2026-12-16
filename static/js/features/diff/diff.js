// SPDX-License-Identifier: MIT

import { State, updateState } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc, showFailure, failureHtml } from "../../shared/dom.js";
import { Api, failureMessage } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";
import { DiffTable, compareLevels, compareCounts, compareVisibleLevels, compareWholeSummary, compareHasSideFlags } from "./diff-table.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // DIFF — the compare view: two version selects, filter pills and one table
    // ═══════════════════════════════════════════════════════════════════════════
    export const Diff = {
      _versions: new RequestSlot(),
      _comparison: new RequestSlot(),
      _displayed: null,
      _filter: "all",
      _versionCount: 0,

      translate() {
        const compare = document.getElementById("diff-compare-btn");
        if (!compare) return;
        document.getElementById("diff-label-a").textContent = t("diffSbomA");
        document.getElementById("diff-label-b").textContent = t("diffSbomB");
        compare.textContent = t("diffCompare");
        // The swap button shows its icon only; the name is for screen readers
        // and the pointer's tooltip.
        const swap = document.getElementById("diff-swap-btn");
        swap?.setAttribute("aria-label", t("diffSwap"));
        swap?.setAttribute("title", t("diffSwap"));
        if (this._displayed) this._render(this._displayed);
      },

      // The whole result: whole-SBOM summary, pills and summary line in the
      // card, the table below it.
      _render(comparison) {
        this._displayed = comparison;
        updateState({ comparedPair: { a: comparison.a, b: comparison.b } });
        const result = document.getElementById("diff-result");
        const status = document.getElementById("diff-status");
        delete status.dataset.i18n;
        const levels = compareLevels(comparison.data);
        const counts = compareCounts(levels);
        if (!levels.length) {
          // No row differs; the whole-SBOM totals are still worth showing (two
          // versions can be alike and both carry findings).
          this._clearTable();
          result.innerHTML = `${DiffTable.whole(compareWholeSummary(comparison.data))}<p class="status-msg status-msg-info">${t("diffNoChanges")}</p>`;
          status.textContent = t("diffNoChanges");
          return;
        }
        result.innerHTML = DiffTable.toolbar(counts, this._filter, compareWholeSummary(comparison.data));
        this._renderTable();
      },

      // Only the table, for the current filter; keeps its horizontal scroll.
      _renderTable() {
        const comparison = this._displayed;
        if (!comparison) return;
        const table = document.getElementById("diff-table");
        const scrollLeft = table.querySelector?.(".diff-scroll")?.scrollLeft ?? 0;
        const visible = compareVisibleLevels(compareLevels(comparison.data), this._filter);
        if (visible.length) {
          table.innerHTML = DiffTable.table(visible, comparison.a, comparison.b, { sideFlags: compareHasSideFlags(comparison.data) });
          const region = table.querySelector?.(".diff-scroll");
          if (region) region.scrollLeft = scrollLeft;
        } else {
          table.innerHTML = `<p class="status-msg status-msg-info diff-no-match">${t("topologyNoMatch")}</p>`;
        }
        table.classList.remove("hidden");
        // The summary again (not re-announced when unchanged), or the no-match text.
        const counts = compareCounts(compareLevels(comparison.data));
        document.getElementById("diff-status").textContent = visible.length
          ? t("diffSummary", counts.added, counts.removed, counts.changed)
          : t("topologyNoMatch");
      },

      _setFilter(filter) {
        if (filter === this._filter) return;
        this._filter = filter;
        this._renderTable();
      },

      _clearTable() {
        const table = document.getElementById("diff-table");
        table.innerHTML = "";
        table.classList.add("hidden");
      },

      cancel() {
        this._versions.cancel();
        this._comparison.cancel();
      },

      // A message in the card's message row (and in the status region): an i18n
      // key, or a failed request's { text, key } (failureMessage). An error can
      // carry 「重試」, which loads the version list again.
      _showMessage(key, { kind = "error", retry = false } = {}) {
        updateState({ comparedPair: null });
        this._displayed = null;
        this._clearTable();
        const result = document.getElementById("diff-result");
        const failure = typeof key === "object" ? key : { text: "", key };
        showFailure(document.getElementById("diff-status"), failure);
        if (!retry) {
          result.innerHTML = failureHtml(failure, { tag: "p", attrs: ` class="status-msg status-msg-${kind}" aria-hidden="true"` });
          return;
        }
        const message = document.createElement("div");
        message.className = `status-msg status-msg-${kind}`;
        const text = document.createElement("span");
        text.setAttribute("aria-hidden", "true");
        showFailure(text, failure);
        const button = document.createElement("button");
        button.type = "button";
        button.className = "control-secondary diff-retry";
        localizeText(button, "retry");
        button.addEventListener("click", () => this._loadVersions({ focusAfter: true }));
        message.replaceChildren(text, button);
        result.replaceChildren(message);
      },

      _showStatusError(key) {
        this._showMessage(key, { retry: key === "diffVersionsFailed" });
      },

      // Swap and compare follow the selection: swap needs two different versions,
      // compare needs at least two versions (pressing it with the same version on
      // both sides explains why nothing is compared).
      _updateControls() {
        const a = document.getElementById("diff-select-a");
        const b = document.getElementById("diff-select-b");
        const enough = this._versionCount >= 2;
        document.getElementById("diff-compare-btn").disabled = !enough;
        document.getElementById("diff-swap-btn").disabled = !enough || a.value === b.value;
      },

      _selectionChanged() {
        this._displayed = null;
        this._filter = "all";
        updateState({ comparedPair: null });
        this._comparison.cancel();
        document.getElementById("diff-result").innerHTML = "";
        this._clearTable();
        const status = document.getElementById("diff-status");
        delete status.dataset.i18n;
        status.textContent = "";
        if (document.getElementById("diff-swap-btn")) this._updateControls();
        if (this._versionCount === 1) this._showMessage("diffNeedTwo", { kind: "info" });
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
        this._filter = "all";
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

        this._clearTable();
        resultEl.innerHTML = `<p class="status-msg status-msg-loading" data-i18n="loading" aria-hidden="true">${t("loading")}</p>`;
        localizeText(status, "loading");

        try {
          const json = await Api.diff(req.projectID, a, b, req.controller.signal);
          if (!isCurrent()) return;
          // An answer without data is a failed comparison, not "no differences".
          if (!json?.data) throw new Error("comparison without data");
          this._render({ data: json.data, a, b });
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          delete status.dataset.i18n;
          status.textContent = "";
          resultEl.innerHTML = failureHtml(failureMessage(e, "diffFailed"), { tag: "p", attrs: ' role="alert" class="status-msg status-msg-error"' });
        } finally {
          this._comparison.finish(req);
        }
      },

      _build(panel) {
        panel.innerHTML = `
          <div class="diff-card">
            <div class="diff-controls">
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-a" for="diff-select-a"></label>
                <select id="diff-select-a" class="control-field diff-select"></select>
              </div>
              <button id="diff-swap-btn" type="button" class="control-secondary diff-swap">
                <svg xmlns="http://www.w3.org/2000/svg" class="control-icon" aria-hidden="true" focusable="false" fill="none" viewBox="0 0 14 14" stroke="currentColor" stroke-width="1.2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M2.5 4.5h9M9.5 2.5l2 2-2 2M11.5 9.5h-9M4.5 7.5l-2 2 2 2" />
                </svg>
              </button>
              <div class="diff-field">
                <label class="control-label diff-label" id="diff-label-b" for="diff-select-b"></label>
                <select id="diff-select-b" class="control-field diff-select"></select>
              </div>
              <button id="diff-compare-btn" type="button" class="control-primary diff-compare"></button>
            </div>
            <div id="diff-result" class="diff-result"></div>
          </div>
          <p id="diff-status" class="site-visually-hidden" role="status"></p>
          <div id="diff-table" class="diff-table-card hidden"></div>`;

        document.getElementById("diff-compare-btn").addEventListener("click", () => this._run());
        document.getElementById("diff-swap-btn").addEventListener("click", () => this._swap());
        for (const id of ["diff-select-a", "diff-select-b"]) {
          document.getElementById(id).addEventListener("change", () => this._selectionChanged());
        }
        document.getElementById("diff-result").addEventListener("change", e => {
          if (e.target.name === "diff-filter" && e.target.checked) this._setFilter(e.target.value);
        });
        document.getElementById("diff-table").addEventListener("click", e => {
          const el = e.target.closest("[data-action='show-component']");
          if (!el) return;
          ComponentModal.show(el.dataset.sbom, el.dataset.component, el);
        });
      },

      async openInPanel() {
        const panel = document.getElementById("panel-diff");
        if (!panel.querySelector("#diff-select-a")) this._build(panel);
        await this._loadVersions();
      },

      // Loads the version list into both selects. focusAfter: the request came
      // from 「重試」, whose button is gone afterwards; focus goes to the first select.
      async _loadVersions({ focusAfter = false } = {}) {
        const selects = ["diff-select-a", "diff-select-b"].map(id => document.getElementById(id));
        const compare = document.getElementById("diff-compare-btn");
        const swap = document.getElementById("diff-swap-btn");
        this._versionCount = 0;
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
          if (!request.projectID) {
            // No project exists: the same reason as an empty one. While a
            // project is still loading nothing is said; its versions follow.
            if (State.noProjects) this._showMessage("diffNeedTwo", { kind: "info" });
            return;
          }
          const json = await Api.listVersions(request.projectID, request.controller.signal);
          if (!isCurrent()) return;
          const versions = (json.data ?? []).map(v => v.version);
          const options = versions.map(n => `<option value="${esc(n)}">${esc(n)}</option>`).join("");
          // The list is newest first. B (after) starts on the newest version and
          // A (before) on the one before it; a single version is shown in both.
          const initial = [versions[1] ?? versions[0], versions[0]];
          selects.forEach((select, i) => {
            select.innerHTML = options;
            if (initial[i] !== undefined) select.value = initial[i];
            select.disabled = versions.length === 0;
          });
          this._versionCount = versions.length;
          this._updateControls();
          if (versions.length < 2) this._showMessage("diffNeedTwo", { kind: "info" });
          if (focusAfter && !selects[0].disabled) selects[0].focus();
        } catch (e) {
          if (!isCurrent()) return;
          this._showMessage(failureMessage(e, "diffVersionsFailed"), { retry: true });
          if (focusAfter) document.querySelector?.("#diff-result .diff-retry")?.focus();
        } finally {
          this._versions.finish(request);
        }
      },

    };
