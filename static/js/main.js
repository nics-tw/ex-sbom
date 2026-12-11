// SPDX-License-Identifier: MIT

import { State } from "./shared/state.js";
import { i18n, t } from "./shared/i18n.js";
import { bindLanguageSwitcher } from "./shared/language-switcher.js";
import { Project } from "./features/project/project.js";
import { Sbom } from "./features/topology/topology.js";
import { ComponentModal } from "./features/component-dialog/component-dialog.js";
import { Search } from "./features/search/search.js";
import { Diff } from "./features/diff/diff.js";
import { MainTab } from "./features/shell/shell.js";
import { VersionHistory } from "./features/version-history/version-history.js";
import { SbomModal } from "./features/import-dialog/import-dialog.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // APP INIT — wire up all event listeners, then load initial data
    // ═══════════════════════════════════════════════════════════════════════════
    document.addEventListener("DOMContentLoaded", () => {
      // Language
      bindLanguageSwitcher(lang => {
        i18n.change(lang);
        Search.translate();
        Diff.translate();
        VersionHistory.translate();
        Sbom.translate();
      });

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

      // Project controls
      const projectName = document.getElementById("project-input");
      const projectNameError = document.getElementById("project-name-error");
      projectName.addEventListener("input", () => {
        if (!projectName.value.trim()) return;
        projectNameError.hidden = true;
        projectName.removeAttribute("aria-invalid");
        projectName.removeAttribute("aria-describedby");
      });
      document.getElementById("project-select").addEventListener("change", e => Project.get(e.target.value));
      document.getElementById("project-switch-btn").addEventListener("click", () => {
        const name = projectName.value.trim();
        if (!name) {
          projectNameError.hidden = false;
          projectName.setAttribute("aria-invalid", "true");
          projectName.setAttribute("aria-describedby", projectNameError.id);
          projectName.focus();
          return;
        }
        projectName.value = "";
        Project.create(name);
      });
      document.getElementById("project-rename-btn").addEventListener("click", () => {
        if (!State.projectID) return;
        const sel     = document.getElementById("project-select");
        const current = sel.options[sel.selectedIndex]?.text || "";
        const name    = prompt(t("projectRenamePrompt"), current);
        if (!name?.trim() || name.trim() === current) return;
        Project.rename(State.projectID, name.trim());
      });
      document.getElementById("project-delete-btn").addEventListener("click", () => {
        if (!State.projectID) return;
        if (!confirm(t("projectDeleteConfirm"))) return;
        Project.delete(State.projectID);
      });


      // Bootstrap
      Project.load();
    });
