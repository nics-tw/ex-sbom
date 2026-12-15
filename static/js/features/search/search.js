// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { localizeText, showFailure, isComposingKey } from "../../shared/dom.js";
import { Api, failureMessage } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { searchCounts, sortSearchResults, filterSearchResults, searchFilterHtml, searchResultsHtml } from "./search-results.js";

    // The status box takes the look of a message in the states without a list.
    const SEARCH_STATE_BOX = {
      searching: "status-msg status-msg-loading",
      empty: "status-msg status-msg-info",
      failed: "status-msg status-msg-error",
    };
    const SEARCH_STATE_TEXT = { searching: "searchSearching", empty: "searchNoResults", failed: "searchFailed" };

    // ═══════════════════════════════════════════════════════════════════════════
    // SEARCH — debounced search; a floating panel with category pills and rows
    // ═══════════════════════════════════════════════════════════════════════════
    export const Search = {
      _results: new RequestSlot(),
      _timer: null,
      // "idle" | "searching" | "results" | "empty" | "failed"
      _state: "idle",
      // The message of the "failed" state ({ text, key }, failureMessage).
      _failure: null,
      // The loaded hits, already sorted, and the total the service reported.
      _rows: [],
      _total: 0,
      // The selected pill: "all" | "component" | "vuln".
      _category: "all",
      // True while a pointer press that started in the search area lasts.
      _pressInside: false,

      translate() {
        if (this._state !== "idle") this._show(this._state, { keepFocus: true });
      },

      // The results float over the page. collapse() hides them without
      // dropping the query, so they do not cover the view underneath;
      // expand() brings them back when the field is used again.
      collapse() {
        const popover = document.getElementById("search-popover");
        if (popover) popover.hidden = true;
      },

      expand() {
        const popover = document.getElementById("search-popover");
        if (popover) popover.hidden = false;
      },

      // Renders one state. The pills and the list exist only with results.
      _show(state, { keepFocus = false } = {}) {
        this._state = state;
        const focus = keepFocus ? this._focusPlace() : null;
        const popover = document.getElementById("search-popover");
        if (popover) popover.dataset.state = state;
        const box = document.getElementById("search-status-box");
        if (box) box.className = "search-status-box" + (SEARCH_STATE_BOX[state] ? " " + SEARCH_STATE_BOX[state] : "");
        const status = document.getElementById("search-status");
        if (status) {
          if (state === "results") localizeText(status, "searchFound", this._total);
          else if (state === "failed") showFailure(status, this._failure ?? { text: "", key: SEARCH_STATE_TEXT.failed });
          else if (SEARCH_STATE_TEXT[state]) localizeText(status, SEARCH_STATE_TEXT[state]);
          else {
            delete status.dataset.i18n;
            delete status.dataset.i18nArgs;
            status.textContent = "";
          }
        }
        document.getElementById("search-retry-btn")?.classList.toggle("hidden", state !== "failed");
        const filter = document.getElementById("search-filter");
        if (filter) filter.innerHTML = state === "results" ? searchFilterHtml(searchCounts(this._rows), this._category) : "";
        this._renderList();
        document.getElementById("search-clear-btn")?.classList.toggle("hidden", state === "idle");
        if (focus) this._restoreFocus(focus);
      },

      _renderList() {
        const container = document.getElementById("search-results");
        if (!container) return;
        if (this._state === "results") {
          container.innerHTML = searchResultsHtml(filterSearchResults(this._rows, this._category));
          container.classList.remove("hidden");
        } else {
          container.classList.add("hidden");
          container.innerHTML = "";
        }
      },

      // Where focus is inside the panel, so a re-render can put it back.
      _focusPlace() {
        const active = document.activeElement;
        if (!active?.closest) return null;
        if (active.closest("#search-filter")) return { pill: true };
        const row = active.closest("#search-results .search-row");
        if (row) return { row: this._rowButtons().indexOf(row) };
        return null;
      },

      _restoreFocus(place) {
        if (place.pill) document.querySelector("#search-filter input:checked")?.focus();
        else if (place.row >= 0) {
          const rows = this._rowButtons();
          rows[Math.min(place.row, rows.length - 1)]?.focus();
        }
      },

      _rowButtons() {
        return Array.from(document.querySelectorAll?.("#search-results .search-row") ?? []);
      },

      setCategory(category) {
        if (category === this._category) return;
        this._category = category;
        // Only the list changes; focus stays on the pill.
        this._renderList();
      },

      schedule(value) {
        const query = value.trim();
        if (!query) {
          this.clear();
          return;
        }
        this._cancel();
        this._category = "all";
        this._show("searching");
        const projectID = State.projectID;
        this._timer = setTimeout(() => {
          this._timer = null;
          if (State.projectID === projectID) this.run(query);
        }, 300);
      },

      _cancel() {
        if (this._timer !== null) clearTimeout(this._timer);
        this._timer = null;
        this._results.cancel();
      },

      // keepFocus: the results replace a list that may hold focus (refresh).
      async run(q, { keepFocus = false } = {}) {
        if (!State.projectID) {
          this._rows = [];
          this._total = 0;
          this._show("empty");
          return;
        }
        const req = this._results.begin({ projectID: State.projectID, q });
        // Only render if this is still the latest request and the project +
        // query are unchanged when the response arrives
        const isCurrent = () =>
          this._results.owns(req) &&
          State.projectID === req.projectID &&
          document.getElementById("search-input").value.trim() === req.q;
        try {
          const json = await Api.search(req.projectID, q, req.controller.signal);
          if (!isCurrent()) return;
          const data = json?.data ?? {};
          this._rows = sortSearchResults(Array.isArray(data.results) ? data.results : []);
          this._total = Number(data.total) || this._rows.length;
          this._show(this._rows.length ? "results" : "empty", { keepFocus });
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          console.error("Search error:", e);
          this._rows = [];
          this._total = 0;
          this._failure = failureMessage(e, SEARCH_STATE_TEXT.failed);
          this._show("failed");
        } finally {
          this._results.finish(req);
        }
      },

      // 「重試」: the same query again. The button goes away, so focus goes to the field.
      retry() {
        const input = document.getElementById("search-input");
        input?.focus();
        const query = input?.value.trim();
        if (!query) return;
        this._cancel();
        this._show("searching");
        this.run(query);
      },

      // The versions changed (one was added, renamed or removed): the hits may
      // name versions that are gone, so the query runs again behind the scenes.
      refresh() {
        const query = document.getElementById("search-input")?.value.trim();
        if (!query || this._state === "idle") return;
        this._cancel();
        this.run(query, { keepFocus: true });
      },

      clear() {
        this._cancel();
        this._rows = [];
        this._total = 0;
        this._category = "all";
        document.getElementById("search-input").value = "";
        this._show("idle");
      },

      // Keyboard inside the search area: ↓ from the field into the rows, ↑/↓,
      // Home/End among the rows, ↑ from the first row back to the field; Esc
      // anywhere clears the query and results and leaves focus in the field.
      onKeydown(e) {
        if (isComposingKey(e)) return;
        const input = document.getElementById("search-input");
        if (e.key === "Escape") {
          e.preventDefault();
          this.clear();
          input?.focus();
          return;
        }
        const rows = this._rowButtons();
        if (!rows.length) return;
        if (e.target === input) {
          if (e.key === "ArrowDown") {
            e.preventDefault();
            this.expand();
            rows[0].focus();
          }
          return;
        }
        const index = rows.indexOf(e.target);
        if (index < 0) return;
        let next = null;
        if (e.key === "ArrowDown") next = rows[Math.min(index + 1, rows.length - 1)];
        else if (e.key === "ArrowUp") next = index === 0 ? input : rows[index - 1];
        else if (e.key === "Home") next = rows[0];
        else if (e.key === "End") next = rows[rows.length - 1];
        if (!next) return;
        e.preventDefault();
        next.focus();
      },

      notePress(inside) {
        this._pressInside = inside;
      },

      // Focus moving to another element outside the search area (Tab, Shift+Tab)
      // collapses the panel, and so does focus leaving the page from the area
      // (Safari's Tab skips buttons, so Shift+Tab from the field goes to the
      // browser's own controls and no element receives focus). It does not
      // collapse when focus goes into the details dialog opened from a row,
      // stays on the field while the window is in the background, leaves a
      // re-rendered row, or falls back to <body> or an ancestor (#main-content)
      // because part of the area is pressed: presses follow the pointer rule.
      onFocusOut(e) {
        const area = e.currentTarget;
        const next = e.relatedTarget;
        if (next?.closest) {
          if (next.closest("#search-area, #component-modal")) return;
          if (next.contains?.(area)) return;
          this.collapse();
          return;
        }
        if (this._pressInside || e.target?.isConnected === false) return;
        setTimeout(() => {
          const active = document.activeElement;
          if (this._pressInside || (active && active !== document.body)) return;
          this.collapse();
        }, 0);
      },
    };
