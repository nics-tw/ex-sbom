// SPDX-License-Identifier: MIT

import { onStateChange } from "./shared/state.js";
import { i18n } from "./shared/i18n.js";
import { bindLanguageSwitcher } from "./shared/language-switcher.js";
import { Project } from "./features/project/project.js";
import { Sbom } from "./features/topology/topology.js";
import { ComponentModal } from "./features/component-dialog/component-dialog.js";
import { Search } from "./features/search/search.js";
import { Diff } from "./features/diff/diff.js";
import { MainTab, Breadcrumb } from "./features/shell/shell.js";
import { VersionHistory } from "./features/version-history/version-history.js";
import { SbomModal } from "./features/import-dialog/import-dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // APP INIT — wire up all event listeners, then load initial data
    // ═══════════════════════════════════════════════════════════════════════════
    document.addEventListener("DOMContentLoaded", () => {
      // The breadcrumb follows project, view, selected tab and compared pair.
      onStateChange(() => Breadcrumb.render());

      // Language
      bindLanguageSwitcher(lang => {
        i18n.change(lang);
        Search.translate();
        Diff.translate();
        VersionHistory.translate();
        Sbom.translate();
        Project.translate();
        Breadcrumb.render();
      });

      // SBOM 分析 tab bar: version history tab, version tabs, keyboard, scrolling
      Sbom.bindTabBar();

      // Main tab switching
      document.getElementById("main-tab-analysis").addEventListener("click", () => MainTab.show("analysis"));
      document.getElementById("main-tab-diff").addEventListener("click",     () => MainTab.show("diff"));

      // SBOM modal
      document.getElementById("sbom-modal").addEventListener("cancel", e => {
        e.preventDefault();
        SbomModal.close();
      });
      document.getElementById("select-sbom-btn").addEventListener("click", () => SbomModal.open());
      document.getElementById("sbom-pick-file-btn").addEventListener("click", () => document.getElementById("sbom-file-input").click());
      document.getElementById("sbom-file-input").addEventListener("change", e => SbomModal._onFileSelected(e.target.files));
      document.getElementById("sbom-modal-cancel").addEventListener("click", () => SbomModal.close());
      document.getElementById("sbom-modal-preview-btn").addEventListener("click", () => SbomModal.preview());
      document.getElementById("sbom-modal-back-btn").addEventListener("click", () => SbomModal.back());
      document.getElementById("sbom-modal-commit-btn").addEventListener("click", () => SbomModal.commit());
      document.getElementById("sbom-version-input").addEventListener("keydown", e => {
        if (e.key === "Enter" && !document.getElementById("sbom-modal-commit-btn").disabled) {
          SbomModal.commit();
        }
      });

      // Search (debounced)
      document.getElementById("search-input").addEventListener("input", e => {
        Search.expand();
        Search.schedule(e.target.value);
      });
      document.getElementById("search-input").addEventListener("focus", () => Search.expand());
      // A press outside the search area closes the floating results. The
      // component dialog is excluded: it opens from a result row and hands
      // focus back to that row when it closes.
      document.addEventListener("pointerdown", e => {
        if (e.target.id === "search-input") Search.expand();
        else if (!e.target.closest?.(".search-controls, #component-modal")) Search.collapse();
      });
      document.getElementById("search-input").addEventListener("keydown", e => {
        if (e.key === "Escape") Search.clear();
      });
      document.getElementById("search-clear-btn").addEventListener("click", () => {
        document.getElementById("search-input").focus();
        Search.clear();
      });

      // Event delegation: search result rows → open component modal
      document.getElementById("search-results").addEventListener("click", e => {
        const row = e.target.closest("[data-action='show-component']");
        if (row) ComponentModal.show(row.dataset.sbom, row.dataset.component, row);
      });

      // Project switcher, project menu and project dialogs
      Project.bind();

      // Version history rows: rename and delete dialogs
      VersionHistory.bind();

      // Bootstrap
      Project.load();
    });
