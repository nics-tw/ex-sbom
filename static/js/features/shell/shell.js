// SPDX-License-Identifier: MIT

import { State, updateState } from "../../shared/state.js";
import { Search } from "../search/search.js";
import { Diff } from "../diff/diff.js";
import { VersionHistory } from "../version-history/version-history.js";
import { breadcrumbParts, renderBreadcrumb } from "./breadcrumb.js";

    export const Breadcrumb = { parts: breadcrumbParts, render: renderBreadcrumb };

    // ═══════════════════════════════════════════════════════════════════════════
    // MAIN TABS — SBOM 分析 / Diff 比對 / 操作教學
    // The tutorial covers the view it was opened from without touching it, so
    // leaving it returns to that view as it was (selected tab, compared pair).
    // ═══════════════════════════════════════════════════════════════════════════
    export const MainTab = {
      _tabs: ["analysis", "diff", "tutorial"],
      // The view under the tutorial, and whether a project switch reset it
      // while the tutorial was shown (then it loads again when shown).
      _behind: "analysis",
      _behindReset: false,

      show(tab) {
        const from = State.view;
        Search.collapse();
        this._tabs.forEach(id => {
          document.getElementById(`panel-${id}`)?.classList.toggle("hidden", id !== tab);
          // The two views are buttons (pressed); the tutorial is a link to #tutorial (current page).
          if (id === "tutorial") {
            document.getElementById("tutorial-btn")?.setAttribute("aria-current", id === tab ? "page" : "false");
          } else {
            document.getElementById(`main-tab-${id}`).setAttribute("aria-pressed", String(id === tab));
          }
        });
        // The version tab bar belongs to the analysis view only.
        document.getElementById("analysis-tabbar").classList.toggle("hidden", tab !== "analysis");
        updateState({ view: tab });
        if (tab === "tutorial") {
          if (from !== "tutorial") {
            this._behind = from;
            this._behindReset = false;
          }
          return;
        }
        const untouched = from === "tutorial" && tab === this._behind && !this._behindReset;
        this._behindReset = false;
        if (untouched) return;
        if (tab === "analysis") {
          Diff.cancel();
          VersionHistory.load();
        } else {
          VersionHistory.invalidate();
          Diff.openInPanel();
        }
      },

      // Back from the tutorial: to `view` when given, else the view it was opened from.
      leaveTutorial(view = null) {
        this.show(view ?? this._behind);
      },

      // A project switch shows the new project's analysis. With the tutorial
      // shown it stays: the analysis is reset behind it and loads on return.
      // keepView: the view shown now loads for the project instead (the user
      // went to 版本比對 while the project was still loading).
      showProject({ keepView = false } = {}) {
        if (State.view !== "tutorial") {
          this.show(keepView ? State.view : "analysis");
          return;
        }
        Diff.cancel();
        VersionHistory.invalidate();
        this._behind = "analysis";
        this._behindReset = true;
      },
    };
