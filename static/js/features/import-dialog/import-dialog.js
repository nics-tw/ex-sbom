// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc } from "../../shared/dom.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Sbom } from "../topology/topology.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";
import { VersionHistory } from "../version-history/version-history.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SBOM MODAL — two-step: pick file → preview → create version
    // ═══════════════════════════════════════════════════════════════════════════
    export const SbomModal = {
      _bomResult: null,
      _sha256: null,
      _bomTimestamp: null,
      _previewToken: null,
      _existingVersion: null,
      // Only this dialog's active project and file can submit its preview.
      _projectID: null,
      _preview: new RequestSlot(),
      _saving: null,

      _resetPreview() {
        this._preview.cancel();
        this._saving = null;
        this._bomResult = null;
        this._sha256 = null;
        this._bomTimestamp = null;
        this._previewToken = null;
        this._existingVersion = null;
        this._projectID = null;
      },

      open() {
        this._resetPreview();
        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        previewBtn.disabled = false;
        previewBtn.textContent = t("uploadPreview");
        previewBtn.classList.remove("control-busy");
        document.getElementById("sbom-modal-commit-btn").textContent = t("uploadCommit");
        document.getElementById("sbom-modal-commit-btn").disabled = false;
        document.getElementById("sbom-modal-commit-btn").classList.remove("control-busy");
        document.getElementById("sbom-file-input").value = "";
        document.getElementById("sbom-filename-display").textContent = t("uploadNoFile");
        document.getElementById("sbom-filename-display").classList.add("sbom-filename-empty");
        document.getElementById("sbom-modal-step1-error").textContent = "";
        document.getElementById("sbom-modal-step1").classList.remove("hidden");
        document.getElementById("sbom-modal-step2").classList.add("hidden");
        const dialog = document.getElementById("sbom-modal");
        dialog.setAttribute("aria-labelledby", "sbom-pick-title");
        if (!dialog.open) dialog.showModal();
      },

      close() {
        const dialog = document.getElementById("sbom-modal");
        if (dialog.open) dialog.close();
        this._resetPreview();
        document.getElementById("sbom-file-input").value = "";
      },

      back() {
        this._resetPreview();
        const button = document.getElementById("sbom-modal-preview-btn");
        button.disabled = false;
        button.textContent = t("uploadPreview");
        button.classList.remove("control-busy");
        document.getElementById("sbom-modal-step2").classList.add("hidden");
        document.getElementById("sbom-modal-step1").classList.remove("hidden");
        document.getElementById("sbom-modal").setAttribute("aria-labelledby", "sbom-pick-title");
        document.getElementById("sbom-pick-file-btn").focus();
      },

      _onFileSelected(files) {
        this._resetPreview();
        const button = document.getElementById("sbom-modal-preview-btn");
        button.disabled = false;
        button.textContent = t("uploadPreview");
        button.classList.remove("control-busy");
        document.getElementById("sbom-filename-display").textContent = files[0]?.name ?? t("uploadNoFile");
        document.getElementById("sbom-filename-display").classList.toggle("sbom-filename-empty", !files[0]);
        document.getElementById("sbom-modal-step1-error").textContent = "";
      },

      async preview() {
        const fileInput = document.getElementById("sbom-file-input");
        const errEl = document.getElementById("sbom-modal-step1-error");
        errEl.textContent = "";

        if (!fileInput.files.length) {
          errEl.textContent = t("uploadMissingFile");

          return;
        }

        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        previewBtn.disabled = true;
        previewBtn.textContent = t("uploadPreviewing");
        previewBtn.classList.add("control-busy");

        this._resetPreview();
        const req = this._preview.begin({ projectID: State.projectID, file: fileInput.files[0] });
        const isCurrent = () => this._preview.owns(req) &&
          State.projectID === req.projectID && fileInput.files[0] === req.file;
        try {
          const resp = await Api.previewSBOM(req.projectID, req.file, req.controller.signal);
          if (!isCurrent()) return;
          const json = await resp.json();
          if (!isCurrent()) return;
          if (!resp.ok) {
            errEl.textContent = json.error || t("uploadPreviewError");

            return;
          }

          const data = json.data;
          this._bomResult = data.bom_result;
          this._sha256 = data.sha256;
          this._bomTimestamp = data.bom_timestamp;
          this._previewToken = data.preview_token;
          this._existingVersion = data.existing_version || "";
          this._projectID = req.projectID;

          const summary = document.getElementById("sbom-preview-summary");
          summary.innerHTML = `
            <div class="sbom-summary">
              <span class="sbom-summary-item">${t("uploadComponentCount")} <strong class="sbom-summary-value">${data.summary.component_count}</strong></span>
              <span class="sbom-summary-item">${t("uploadVulnCount")} <strong class="sbom-summary-value">${data.summary.vuln_count}</strong></span>
            </div>`;
      this._renderPreviewTopology(summary, data.bom_result, data.go_advisories, data.remediation_by_component);

          const displayName = data.filename || req.file.name;
          document.getElementById("sbom-preview-title").innerHTML =
            `${t("uploadPreviewTitle")} <span class="sbom-preview-file">— ${esc(displayName)}</span>`;
          document.getElementById("sbom-version-input").value = "";

          const commitBtn = document.getElementById("sbom-modal-commit-btn");
          if (this._existingVersion) {
            document.getElementById("sbom-version-hint").textContent =
              t("uploadDuplicate", this._existingVersion);
            document.getElementById("sbom-version-hint").classList.add("status-msg", "status-msg-warning");
            commitBtn.disabled = true;
          } else {
            document.getElementById("sbom-version-hint").textContent =
              t("uploadVersionHint");
            document.getElementById("sbom-version-hint").classList.remove("status-msg", "status-msg-warning");
            commitBtn.disabled = false;
          }

          document.getElementById("sbom-modal-step2-error").textContent = "";
          document.getElementById("sbom-modal-step1").classList.add("hidden");
          document.getElementById("sbom-modal-step2").classList.remove("hidden");
          document.getElementById("sbom-modal").setAttribute("aria-labelledby", "sbom-preview-title");
          document.getElementById("sbom-version-input").focus();
        } catch (e) {
          if (!isCurrent()) return;
          errEl.textContent = e.message || t("uploadPreviewError");

        } finally {
          if (this._preview.owns(req)) {
            previewBtn.disabled = false;
            previewBtn.textContent = t("uploadPreview");
            previewBtn.classList.remove("control-busy");
          }
          this._preview.finish(req);
        }
      },

      async commit() {
        if (this._saving) return;
        const version = document.getElementById("sbom-version-input").value.trim();
        const errEl = document.getElementById("sbom-modal-step2-error");
        errEl.textContent = "";
        // A blank name is shown under the field; other failures as a message box.
        errEl.classList.toggle("sbom-field-error", !version);

        if (!version) {
          errEl.textContent = t("uploadVersionRequired");

          return;
        }

        // the preview result is only valid for the project it was scanned
        // against; refuse to commit if the user switched project meanwhile
        if (!this._bomResult || !this._previewToken || this._projectID == null) {
          errEl.textContent = t("uploadPreviewExpired");

          return;
        }
        if (State.projectID !== this._projectID) {
          errEl.textContent = t("uploadProjectChanged");

          return;
        }

        const commitBtn = document.getElementById("sbom-modal-commit-btn");
        const projectID = this._projectID;
        const saving = { projectID };
        this._saving = saving;
        const isCurrent = () => this._saving === saving &&
          State.projectID === saving.projectID;
        commitBtn.disabled = true;
        commitBtn.textContent = t("uploadSaving");
        commitBtn.classList.add("control-busy");

        try {
          const resp = await Api.commitSBOM(projectID, version, this._bomResult, this._sha256, this._bomTimestamp, this._previewToken);
          const json = await resp.json();
          if (!isCurrent()) {
            // The write may already have completed. Refresh only its project.
            if (resp.ok && State.projectID === projectID) VersionHistory.refreshIfVisible();
            return;
          }
          if (resp.status === 409 || !resp.ok) {
            errEl.textContent = json.error || t("uploadSaveError");

            return;
          }

          this.close();
          Sbom.addTab(version);
          // The new version's tab is selected; the hidden 「新增版本」 cannot keep focus.
          Sbom.focusActiveTab();
          VersionHistory.load();
        } catch (e) {
          if (!isCurrent()) return;
          errEl.textContent = e.message || t("uploadSaveError");

        } finally {
          if (this._saving === saving) {
            this._saving = null;
            commitBtn.disabled = false;
            commitBtn.textContent = t("uploadCommit");
            commitBtn.classList.remove("control-busy");
          }
        }
      },

      _renderPreviewTopology(container, bomResult, goAdvisories = {}, remediationByComponent = {}) {
        const depLevel = bomResult?.DependencyLevel || {};
        const compInfo = bomResult?.ComponentInfo || {};
        const levels = Object.entries(depLevel).map(([lvlStr, components]) => {
          let totalVulns = 0;
          const withVuln = [], withVulnDep = [];
          components.forEach(comp => {
            const info = compInfo[comp] || {};
            totalVulns += info.vuln_number || 0;
            if ((info.vuln_number || 0) > 0) withVuln.push(comp);
            if (info.contains_vuln_dep && !(info.vuln_number > 0)) withVulnDep.push(comp);
          });
          return { level: parseInt(lvlStr), components, components_with_vuln: withVuln, components_with_vuln_dep: withVulnDep, total_vulns: totalVulns };
        }).sort((a, b) => a.level - b.level);

        const wrap = document.createElement("div");
        wrap.className = "sbom-preview-topology";
        if (levels.length === 0) {
          wrap.className = "";
          wrap.innerHTML = `<div class="status-msg status-msg-info">無元件資料</div>`;
        } else {
          levels.forEach(lvl => wrap.appendChild(this._buildPreviewLevelPanel(lvl, compInfo, bomResult, goAdvisories, remediationByComponent)));
        }
        container.appendChild(wrap);
      },

      _buildPreviewLevelPanel(level, compInfo, bomResult, goAdvisories, remediationByComponent) {
        const panel = document.createElement("div");
        panel.className = "topology-group sbom-preview-group";

        const hdr = document.createElement("div");
        hdr.className = "topology-group-header sbom-preview-group-header";
        const titleEl = document.createElement("div");
        titleEl.className = "topology-group-title";
        if (level.level === 0) {
          titleEl.innerHTML = `<span class="topology-group-name">${t("rootLevel")}</span> <span class="topology-group-desc">${t("topLevelDependencies")}</span>`;
        } else {
          titleEl.innerHTML = `<span class="topology-group-name">${t("level", level.level)}</span> <span class="topology-group-desc">${t("componentsCount", level.components.length)}</span>`;
        }
        const badge = document.createElement("div");
        badge.className = "topology-group-count";
        if (level.total_vulns > 0) {
          localizeText(badge, "vulnerabilities", level.total_vulns);
        } else {
          localizeText(badge, "noVulnerabilities");
        }
        hdr.appendChild(titleEl);
        hdr.appendChild(badge);
        panel.appendChild(hdr);

        const body = document.createElement("div");
        body.className = "topology-group-body";
        body.appendChild(Sbom._buildTopologyList(level, level.components, (comp, trigger) => {
          const info = Object.hasOwn(compInfo, comp) ? compInfo[comp] : {};
          const candidates = Object.hasOwn(goAdvisories, comp) ? goAdvisories[comp] : null;
          const details = {
            ...info,
            remediation: Object.hasOwn(remediationByComponent, comp) ? remediationByComponent[comp] : null,
            vulns: candidates ? info.vulns.map((vuln, i) => ({ ...vuln, ...candidates[i] })) : info.vulns,
          };
          ComponentModal.showFromLocal(comp, details, bomResult, trigger);
        }));
        panel.appendChild(body);
        return panel;
      },
    };
