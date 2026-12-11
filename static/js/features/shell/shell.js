// SPDX-License-Identifier: MIT

import { Search } from "../search/search.js";
import { Diff } from "../diff/diff.js";
import { VersionHistory } from "../version-history/version-history.js";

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
        if (tab === "analysis") {
          Diff.cancel();
          VersionHistory.load();
        } else {
          VersionHistory.invalidate();
          Diff.openInPanel();
        }
      },
    };
