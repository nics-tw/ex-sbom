// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { localizeText } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { ResultView } from "../../shared/result-view.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SEARCH — debounced search with event delegation for result clicks
    // ═══════════════════════════════════════════════════════════════════════════
    export const Search = {
      _results: new RequestSlot(),
      _timer: null,
      _displayed: null,

      translate() {
        if (this._displayed) this._render(this._displayed);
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

      _render(data) {
        this._displayed = data;
        ResultView.search(document.getElementById("search-results"), document.getElementById("search-clear-btn"), data);
        const status = document.getElementById("search-status");
        if (status) {
          if (data.total) localizeText(status, "searchFound", data.total);
          else localizeText(status, "searchNoResults");
        }
      },

      schedule(value) {
        this._displayed = null;
        const query = value.trim();
        if (!query) {
          this.clear();
          return;
        }
        this._cancel();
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

      async run(q) {
        if (!State.projectID) return;
        const req = this._results.begin({ projectID: State.projectID, q });
        // Only render if this is still the latest request and the project +
        // query are unchanged when the response arrives
        const isCurrent = () =>
          this._results.owns(req) &&
          State.projectID === req.projectID &&
          document.getElementById("search-input").value.trim() === req.q;
        const status = document.getElementById("search-status");
        try {
          const json = await Api.search(req.projectID, q, req.controller.signal);
          if (!isCurrent()) return;
          this._render(json.data);
        } catch (e) {
          if (e.name === "AbortError" || !isCurrent()) return;
          console.error("Search error:", e);
          const results = document.getElementById("search-results");
          results.classList.add("hidden");
          results.innerHTML = "";
          document.getElementById("search-clear-btn").classList.remove("hidden");
          if (status) localizeText(status, "searchFailed");
        } finally {
          this._results.finish(req);
        }
      },

      clear() {
        this._displayed = null;
        this._cancel();
        document.getElementById("search-input").value = "";
        const container = document.getElementById("search-results");
        container.classList.add("hidden");
        container.innerHTML = "";
        document.getElementById("search-clear-btn").classList.add("hidden");
        const status = document.getElementById("search-status");
        if (status) {
          delete status.dataset.i18n;
          delete status.dataset.i18nArgs;
          status.textContent = "";
        }
      },
    };
