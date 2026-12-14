// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { localizeText, esc } from "../../shared/dom.js";
import { _severityFromCvss, formatCvss } from "../../shared/format.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";
import { Sbom } from "../topology/topology.js";
import { ComponentModal } from "../component-dialog/component-dialog.js";
import { VersionHistory } from "../version-history/version-history.js";

    // The details of one preview component: its info, its remediation and its
    // findings with the Go advisory candidates merged in. A component may have
    // candidates but no info of its own in the preview: what there is is shown.
    export function previewDetails(comp, compInfo = {}, goAdvisories = {}, remediationByComponent = {}) {
      const info = Object.hasOwn(compInfo, comp) && compInfo[comp] ? compInfo[comp] : {};
      const candidates = Object.hasOwn(goAdvisories, comp) && Array.isArray(goAdvisories[comp]) ? goAdvisories[comp] : null;
      const vulns = Array.isArray(info.vulns) ? info.vulns : [];
      return {
        ...info,
        remediation: Object.hasOwn(remediationByComponent, comp) ? remediationByComponent[comp] : null,
        vulns: candidates
          ? Array.from({ length: Math.max(vulns.length, candidates.length) }, (_, i) => ({ ...vulns[i], ...candidates[i] }))
          : vulns,
      };
    }

    // The preview response has no per-severity numbers: each finding listed in
    // the preview data is counted by its CVSS, with the rule of the component
    // details (missing → Unknown, 0.0 → None).
    export const PREVIEW_SEVERITIES = ["Critical", "High", "Medium", "Low", "None", "Unknown"];
    export function previewSeverityCounts(componentInfo) {
      const counts = Object.fromEntries(PREVIEW_SEVERITIES.map(level => [level, 0]));
      for (const info of Object.values(componentInfo && typeof componentInfo === "object" ? componentInfo : {})) {
        for (const vuln of Array.isArray(info?.vulns) ? info.vulns : []) {
          counts[_severityFromCvss(formatCvss(vuln?.cvss_score) ?? "")] += 1;
        }
      }
      return counts;
    }

    // A failed preview, by HTTP status only (the service's texts are English and
    // not parsed): 400 = the file cannot be read as a supported SBOM (XML, other
    // file types, unknown or broken SBOM), 413 = too large, 502 = the vulnerability
    // scan could not run (no queryable components, or the scanner failed).
    export function previewErrorKey(status) {
      if (status === 400) return "uploadUnreadable";
      if (status === 413) return "uploadTooLarge";
      if (status === 502) return "uploadScanFailed";
      return "uploadPreviewError";
    }

    // ═══════════════════════════════════════════════════════════════════════════
    // SBOM MODAL — two-step: pick file → preview → create version
    // ═══════════════════════════════════════════════════════════════════════════
    export const SbomModal = {
      _bomResult: null,
      _sha256: null,
      _bomTimestamp: null,
      _previewToken: null,
      _existingVersion: null,
      // The chosen file's whole name (title of details opened from the preview).
      _previewFileName: "",
      // Only this dialog's active project and file can submit its preview.
      _projectID: null,
      _preview: new RequestSlot(),
      _saving: null,
      // The button that opened the dialog; focus returns to it when the dialog
      // is dismissed (not left to the browser, which remembers whatever had
      // focus, and Safari does not focus a pressed button).
      _opener: null,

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

      open(opener = null) {
        this._opener = opener;
        this._resetPreview();
        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        previewBtn.disabled = false;
        previewBtn.textContent = t("uploadPreview");
        previewBtn.classList.remove("control-busy");
        document.getElementById("sbom-modal-commit-btn").textContent = t("uploadCommit");
        document.getElementById("sbom-modal-commit-btn").disabled = false;
        document.getElementById("sbom-modal-commit-btn").classList.remove("control-busy");
        document.getElementById("sbom-modal-back-btn").disabled = false;
        document.getElementById("sbom-pick-file-btn").disabled = false;
        document.getElementById("sbom-file-input").value = "";
        document.getElementById("sbom-filename-display").textContent = t("uploadNoFile");
        document.getElementById("sbom-filename-display").classList.add("sbom-filename-empty");
        this._message("sbom-modal-step1-error", null);
        document.getElementById("sbom-modal-step1").classList.remove("hidden");
        document.getElementById("sbom-modal-step2").classList.add("hidden");
        const dialog = document.getElementById("sbom-modal");
        dialog.classList.remove("sbom-dialog-covered");
        dialog.setAttribute("aria-labelledby", "sbom-pick-title");
        if (!dialog.open) dialog.showModal();
      },

      close({ returnFocus = true } = {}) {
        const dialog = document.getElementById("sbom-modal");
        const wasOpen = dialog.open;
        const opener = this._opener;
        this._opener = null;
        dialog.classList.remove("sbom-dialog-covered");
        if (dialog.open) dialog.close();
        this._resetPreview();
        document.getElementById("sbom-file-input").value = "";
        if (wasOpen && returnFocus && opener?.isConnected && opener.getClientRects?.().length) opener.focus();
      },

      back() {
        this._resetPreview();
        const button = document.getElementById("sbom-modal-preview-btn");
        button.disabled = false;
        button.textContent = t("uploadPreview");
        button.classList.remove("control-busy");
        document.getElementById("sbom-pick-file-btn").disabled = false;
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
        this._message("sbom-modal-step1-error", null);
      },

      // Shows a message (an i18n key, or the service's own sentence with raw) or
      // clears it. Keys are kept on the element so a language change re-translates.
      _message(id, key, { raw = false, args = [] } = {}) {
        const el = document.getElementById(id);
        if (!el) return;
        if (!key) {
          delete el.dataset.i18n;
          delete el.dataset.i18nArgs;
          el.textContent = "";
        } else if (raw) {
          delete el.dataset.i18n;
          delete el.dataset.i18nArgs;
          el.textContent = key;
        } else {
          localizeText(el, key, ...args);
        }
      },

      // Version name messages: a field error (red field, replaces the hint) or a
      // message box under the hint. lockCommit: the preview must be redone first.
      _step2Error(key, { field = false, raw = false, lockCommit = false } = {}) {
        const errEl = document.getElementById("sbom-modal-step2-error");
        errEl.classList.toggle("sbom-field-error", field && Boolean(key));
        document.getElementById("sbom-version-input").setAttribute("aria-invalid", field && key ? "true" : "false");
        this._message("sbom-modal-step2-error", key, { raw });
        if (lockCommit) document.getElementById("sbom-modal-commit-btn").disabled = true;
      },

      async preview() {
        const fileInput = document.getElementById("sbom-file-input");
        const errorId = "sbom-modal-step1-error";
        this._message(errorId, null);

        if (!fileInput.files.length) {
          this._message(errorId, "uploadMissingFile");
          return;
        }

        const previewBtn = document.getElementById("sbom-modal-preview-btn");
        const pickBtn = document.getElementById("sbom-pick-file-btn");
        previewBtn.disabled = true;
        previewBtn.textContent = t("uploadPreviewing");
        previewBtn.classList.add("control-busy");
        // Another file cannot be chosen while this one is being previewed.
        pickBtn.disabled = true;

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
            this._message(errorId, previewErrorKey(resp.status));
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
          summary.innerHTML = this._summaryHtml(data.summary, data.bom_result?.ComponentInfo);
          this._renderPreviewTopology(summary, data.bom_result, data.go_advisories, data.remediation_by_component);

          // The whole name of the chosen file (the service cuts the last extension).
          const displayName = req.file.name || data.filename || "";
          this._previewFileName = displayName;
          document.getElementById("sbom-preview-title").innerHTML =
            `<span data-i18n="uploadPreviewTitle">${t("uploadPreviewTitle")}</span> <span class="sbom-preview-file">— ${esc(displayName)}</span>`;
          document.getElementById("sbom-version-input").value = "";

          // The same file content is already a version: the warning sits under the
          // hint and saving stays disabled (the file must be changed, not the name).
          const commitBtn = document.getElementById("sbom-modal-commit-btn");
          this._message("sbom-version-hint", "uploadVersionHint");
          if (this._existingVersion) {
            this._message("sbom-duplicate-warning", "uploadDuplicate", { args: [this._existingVersion] });
            commitBtn.disabled = true;
          } else {
            this._message("sbom-duplicate-warning", null);
            commitBtn.disabled = false;
          }

          this._step2Error(null);
          document.getElementById("sbom-modal-step1").classList.add("hidden");
          document.getElementById("sbom-modal-step2").classList.remove("hidden");
          document.getElementById("sbom-modal").setAttribute("aria-labelledby", "sbom-preview-title");
          document.getElementById("sbom-version-input").focus();
        } catch {
          if (!isCurrent()) return;
          this._message(errorId, "uploadPreviewError");
        } finally {
          if (this._preview.owns(req)) {
            previewBtn.disabled = false;
            previewBtn.textContent = t("uploadPreview");
            previewBtn.classList.remove("control-busy");
            pickBtn.disabled = false;
          }
          this._preview.finish(req);
        }
      },

      async commit() {
        if (this._saving) return;
        const version = document.getElementById("sbom-version-input").value.trim();
        this._step2Error(null);

        // A blank name is shown under the field; other failures as a message box.
        if (!version) {
          this._step2Error("uploadVersionRequired", { field: true });
          return;
        }

        // the preview result is only valid for the project it was scanned
        // against; refuse to commit if the user switched project meanwhile
        if (!this._bomResult || !this._previewToken || this._projectID == null) {
          this._step2Error("uploadPreviewExpired", { lockCommit: true });
          return;
        }
        if (State.projectID !== this._projectID) {
          this._step2Error("uploadProjectChanged", { lockCommit: true });
          return;
        }

        const commitBtn = document.getElementById("sbom-modal-commit-btn");
        const projectID = this._projectID;
        const saving = { projectID };
        this._saving = saving;
        const isCurrent = () => this._saving === saving &&
          State.projectID === saving.projectID;
        const backBtn = document.getElementById("sbom-modal-back-btn");
        commitBtn.disabled = true;
        commitBtn.textContent = t("uploadSaving");
        commitBtn.classList.add("control-busy");
        backBtn.disabled = true;
        let lockCommit = false;

        try {
          const resp = await Api.commitSBOM(projectID, version, this._bomResult, this._sha256, this._bomTimestamp, this._previewToken);
          const json = await resp.json();
          if (!isCurrent()) {
            // The write may already have completed. Refresh only its project.
            if (resp.ok && State.projectID === projectID) VersionHistory.refreshIfVisible();
            return;
          }
          // 409 is a duplicate file OR a duplicate name, told apart only by the
          // service's sentence: that sentence is shown as it is. 400 means the
          // preview no longer matches (token or checksum): preview again.
          if (resp.status === 409) {
            if (json?.error) this._step2Error(json.error, { raw: true });
            else this._step2Error("uploadSaveError");
            return;
          }
          if (resp.status === 400) {
            lockCommit = true;
            this._step2Error("uploadPreviewExpired");
            return;
          }
          if (!resp.ok) {
            this._step2Error("uploadSaveError");
            return;
          }

          this.close({ returnFocus: false });
          Sbom.addTab(version);
          // The new version's tab is selected; the hidden 「新增版本」 cannot keep focus.
          Sbom.focusActiveTab();
          VersionHistory.load();
        } catch {
          if (!isCurrent()) return;
          this._step2Error("uploadSaveError");
        } finally {
          if (this._saving === saving) {
            this._saving = null;
            commitBtn.disabled = lockCommit;
            commitBtn.textContent = t("uploadCommit");
            commitBtn.classList.remove("control-busy");
            backBtn.disabled = false;
          }
        }
      },

      // Counts card: components and findings, then the six severity levels.
      _summaryHtml(summary = {}, componentInfo = {}) {
        const counts = previewSeverityCounts(componentInfo);
        const total = (key, value) =>
          `<span data-i18n="${key}" data-i18n-args="${esc(JSON.stringify([value]))}">${esc(t(key, value))}</span>`;
        const levels = PREVIEW_SEVERITIES.map(level => `
            <li class="severity-marker severity-${level.toLowerCase()} sbom-severity">
              <span data-i18n="severity${level}">${esc(t("severity" + level))}</span> <span>${counts[level]}</span>
            </li>`).join("");
        return `
          <div class="sbom-summary">
            <p class="sbom-summary-counts">${total("uploadComponentTotal", summary.component_count ?? 0)}
              ${total("uploadVulnTotal", summary.vuln_count ?? 0)}</p>
            <span id="sbom-severity-label" class="site-visually-hidden" data-i18n="uploadSeverityCounts">${esc(t("uploadSeverityCounts"))}</span>
            <ul class="sbom-severity-list" role="list" aria-labelledby="sbom-severity-label">${levels}</ul>
          </div>`;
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
          wrap.innerHTML = `<div class="status-msg status-msg-info" data-i18n="uploadNoComponents">${t("uploadNoComponents")}</div>`;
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
          titleEl.innerHTML = `<span class="topology-group-name">${t("rootLevel")}</span>${t("titleGap")}<span class="topology-group-desc topology-group-desc-root">${t("topLevelDependencies")}</span>`;
        } else {
          titleEl.innerHTML = `<span class="topology-group-name">${t("level", level.level)}</span>${t("titleGap")}<span class="topology-group-desc">${t("componentsCount", level.components.length)}</span>`;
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
          const details = previewDetails(comp, compInfo, goAdvisories, remediationByComponent);
          // The preview steps aside while the details show and comes back as it
          // was (scroll position, typed version name) when they close.
          const dialog = document.getElementById("sbom-modal");
          dialog.classList.add("sbom-dialog-covered");
          ComponentModal.showFromLocal(comp, details, bomResult, trigger, {
            fileName: this._previewFileName,
            onClose: () => dialog.classList.remove("sbom-dialog-covered"),
          });
        }));
        panel.appendChild(body);
        return panel;
      },
    };
