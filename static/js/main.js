// SPDX-License-Identifier: MIT

import { isComposingKey } from "./shared/dom.js";
import { onStateChange } from "./shared/state.js";
import { i18n } from "./shared/i18n.js";
import { bindLanguageSwitcher } from "./shared/language-switcher.js";
import { bindPointerFocus } from "./shared/pointer-focus.js";
import { Project } from "./features/project/project.js";
import { Sbom } from "./features/topology/topology.js";
import { ComponentModal } from "./features/component-dialog/component-dialog.js";
import { Search } from "./features/search/search.js";
import { Diff } from "./features/diff/diff.js";
import { MainTab, Breadcrumb } from "./features/shell/shell.js";
import { VersionHistory } from "./features/version-history/version-history.js";
import { SbomModal } from "./features/import-dialog/import-dialog.js";
import { Sidebar } from "./features/sidebar/sidebar.js";
import { Tutorial } from "./features/tutorial/tutorial.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // APP INIT — wire up all event listeners, then load initial data
    // ═══════════════════════════════════════════════════════════════════════════
    document.addEventListener("DOMContentLoaded", () => {
      // A pressed button takes focus on every engine (Safari does not move it),
      // before any click handler below runs.
      bindPointerFocus();

      // The breadcrumb follows project, view, selected tab and compared pair.
      onStateChange(() => Breadcrumb.render());

      // Sidebar: expanded column, rail or phone drawer; rail tooltips and language
      // menu; a project switch closes the drawer.
      Sidebar.bind();
      onStateChange(() => Sidebar.onStateChange());

      // Language
      bindLanguageSwitcher(lang => {
        i18n.change(lang);
        Search.translate();
        Diff.translate();
        VersionHistory.translate();
        Sbom.translate();
        Project.translate();
        Sidebar.translate();
        Breadcrumb.render();
      });

      // SBOM 分析 tab bar: version history tab, version tabs, keyboard, scrolling
      Sbom.bindTabBar();

      // Main tab switching
      document.getElementById("main-tab-analysis").addEventListener("click", () => MainTab.show("analysis"));
      document.getElementById("main-tab-diff").addEventListener("click",     () => MainTab.show("diff"));

      // Tutorial: the sidebar link, Back / Forward and the …#tutorial address
      Tutorial.bind({
        open: () => MainTab.show("tutorial"),
        leave: view => MainTab.leaveTutorial(view),
        show: view => MainTab.show(view),
      });
      onStateChange(() => Tutorial.onStateChange());
      if (Tutorial.requested()) MainTab.show("tutorial");

      // SBOM modal
      document.getElementById("sbom-modal").addEventListener("cancel", e => {
        e.preventDefault();
        SbomModal.dismiss();
      });
      document.getElementById("select-sbom-btn").addEventListener("click", e => SbomModal.open(e.currentTarget));
      document.getElementById("sbom-pick-file-btn").addEventListener("click", () => document.getElementById("sbom-file-input").click());
      document.getElementById("sbom-file-input").addEventListener("change", e => SbomModal._onFileSelected(e.target.files));
      document.getElementById("sbom-modal-cancel").addEventListener("click", () => SbomModal.dismiss());
      // The header close button of either step.
      document.getElementById("sbom-modal").addEventListener("click", e => {
        if (e.target.closest?.("[data-sbom-close]")) SbomModal.dismiss();
      });
      document.getElementById("sbom-modal-preview-btn").addEventListener("click", () => SbomModal.preview());
      document.getElementById("sbom-modal-back-btn").addEventListener("click", () => SbomModal.back());
      document.getElementById("sbom-modal-commit-btn").addEventListener("click", () => SbomModal.commit());
      document.getElementById("sbom-version-input").addEventListener("keydown", e => {
        if (isComposingKey(e)) return;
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
        Search.notePress(Boolean(e.target.closest?.("#search-area")));
        if (e.target.id === "search-input") Search.expand();
        else if (!e.target.closest?.(".search-controls, #component-modal")) Search.collapse();
      });
      document.addEventListener("pointerup", () => Search.notePress(false));
      document.addEventListener("pointercancel", () => Search.notePress(false));
      // Keyboard in the search area (field, pills, rows); focus leaving it with
      // Tab or Shift+Tab collapses the results.
      document.getElementById("search-area")?.addEventListener("keydown", e => Search.onKeydown(e));
      document.getElementById("search-area")?.addEventListener("focusout", e => Search.onFocusOut(e));
      document.getElementById("search-clear-btn").addEventListener("click", () => {
        document.getElementById("search-input").focus();
        Search.clear();
      });
      document.getElementById("search-retry-btn")?.addEventListener("click", () => Search.retry());
      document.getElementById("search-filter")?.addEventListener("change", e => {
        if (e.target.name === "search-category" && e.target.checked) Search.setCategory(e.target.value);
      });

      // Event delegation: a result row opens the centred details dialog. The
      // panel steps aside while it is open and comes back before focus returns
      // to the row.
      document.getElementById("search-results").addEventListener("click", e => {
        const row = e.target.closest("[data-action='show-component']");
        if (!row) return;
        Search.collapse();
        ComponentModal.show(row.dataset.sbom, row.dataset.component, row, { onClose: () => Search.expand() });
      });

      // Project switcher, project menu and project dialogs
      Project.bind({ menuPlacement: () => Sidebar.menuPlacement("project") });

      // Version history rows: rename and delete dialogs
      VersionHistory.bind();

      // Bootstrap
      Project.load();
    });
