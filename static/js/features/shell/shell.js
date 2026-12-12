// SPDX-License-Identifier: MIT

import { updateState } from "../../shared/state.js";
import { Search } from "../search/search.js";
import { Diff } from "../diff/diff.js";
import { VersionHistory } from "../version-history/version-history.js";
import { breadcrumbParts, renderBreadcrumb } from "./breadcrumb.js";

    export const Breadcrumb = { parts: breadcrumbParts, render: renderBreadcrumb };

    // ═══════════════════════════════════════════════════════════════════════════
    // MAIN TABS — SBOM 分析 / Diff 比對
    // ═══════════════════════════════════════════════════════════════════════════
    export const MainTab = {
      _tabs: ["analysis", "diff"],

      show(tab) {
        Search.collapse();
        this._tabs.forEach(id => {
          document.getElementById(`panel-${id}`).classList.toggle("hidden", id !== tab);
          const btn = document.getElementById(`main-tab-${id}`);
          btn.setAttribute("aria-pressed", String(id === tab));
        });
        // The version tab bar belongs to the analysis view only.
        document.getElementById("analysis-tabbar").classList.toggle("hidden", tab !== "analysis");
        updateState({ view: tab });
        if (tab === "analysis") {
          Diff.cancel();
          VersionHistory.load();
        } else {
          VersionHistory.invalidate();
          Diff.openInPanel();
        }
      },
    };
