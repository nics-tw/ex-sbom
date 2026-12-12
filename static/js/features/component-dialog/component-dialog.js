// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { _getVulnDepPaths, _severityFromCvss, _severityClass, _renderMarkdown } from "../../shared/format.js";
import { Api } from "../../shared/api.js";
import { RequestSlot } from "../../shared/request-slot.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPONENT MODAL — lazy-created, event delegation for vuln toggles
    // ═══════════════════════════════════════════════════════════════════════════
    export const ComponentModal = {
      _details: new RequestSlot(),
      _ensureModal() {
        if (document.getElementById("component-modal")) return;
        const modal = document.createElement("dialog");
        modal.id = "component-modal";
        modal.setAttribute("aria-labelledby", "component-modal-title");
        modal.className = "component-dialog";
        modal.innerHTML = `
          <div class="component-dialog-frame">
            <div class="component-dialog-header">
              <h2 class="component-dialog-title" id="component-modal-title"></h2>
              <button type="button" id="component-modal-close" class="component-dialog-close" autofocus>
                <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="component-dialog-close-icon" fill="none" viewBox="0 0 14 14" stroke="currentColor">
                  <path stroke-linecap="round" stroke-width="1.5" d="M3 11 11 3M3 3l8 8" />
                </svg>
              </button>
            </div>
            <p class="site-visually-hidden" role="status" id="component-modal-status"></p>
            <div class="component-dialog-body" id="component-modal-content"
                 role="region" aria-labelledby="component-modal-title" tabindex="0"></div>
          </div>`;
        document.body.appendChild(modal);

        document.getElementById("component-modal-close").addEventListener("click", () => this.close());
        modal.addEventListener("cancel", event => {
          event.preventDefault();
          this.close();
        });

        // Event delegation for vuln accordion toggles
        document.getElementById("component-modal-content").addEventListener("click", e => {
          const header = e.target.closest("[data-vuln-id]");
          if (!header) return;
          const id = header.dataset.vulnId;
          const details = document.getElementById(`vuln-body-${id}`);
          if (!details) return;
          const hidden = details.classList.toggle("hidden");
          // The chevron (#vuln-chevron-N) turns via CSS on [aria-expanded].
          header.setAttribute("aria-expanded", String(!hidden));
        });
      },

      _open(component, trigger) {
        const modal = document.getElementById("component-modal");
        const closeButton = document.getElementById("component-modal-close");
        closeButton.setAttribute("aria-label", t("close"));
        document.getElementById("component-modal-title").textContent = t("componentDetailsFor", component);
        document.getElementById("component-modal-status").textContent = "";
        if (!modal.open) {
          this._trigger = trigger;
          this._projectId = State.projectID;
          modal.showModal();
        }
        closeButton.focus({ preventScroll: true });
        return modal;
      },

      close() {
        this._details.cancel();
        const modal = document.getElementById("component-modal");
        if (!modal?.open) return;
        modal.close();
        const trigger = this._trigger;
        this._trigger = null;
        if (this._projectId === State.projectID && trigger?.isConnected && trigger.getClientRects().length) {
          trigger.focus({ preventScroll: true });
        } else {
          const fallback = document.querySelector("dialog[open] button[autofocus]") ||
            document.getElementById("project-menu-btn");
          fallback?.focus({ preventScroll: true });
        }
      },

      async show(sbomName, component, trigger = document.activeElement) {
        this._ensureModal();
        const req = this._details.begin({ projectID: State.projectID, sbomName, component });
        const modal = this._open(component, trigger);
        const isCurrent = () => this._details.owns(req) &&
          State.projectID === req.projectID &&
          modal.open;
        const status = document.getElementById("component-modal-status");
        status.textContent = t("loading");
        document.getElementById("component-modal-content").innerHTML = `
          <p class="status-msg status-msg-loading" data-i18n="loading">${t("loading")}</p>`;

        try {
          const [compRes, vulnDepRes] = await Promise.all([
            Api.getComponent(req.projectID, sbomName, component, req.controller.signal).catch(() => null),
            Api.getVulnDep(req.projectID, sbomName, component, req.controller.signal).catch(() => null),
          ]);
          if (!isCurrent()) return;
          if (!compRes?.data) throw new Error(t("componentLoadError"));
          this._renderDetails(compRes.data, vulnDepRes?.data || []);
          status.textContent = t("componentLoaded");
        } catch {
          if (!isCurrent()) return;
          status.textContent = t("componentLoadError");
          document.getElementById("component-modal-content").innerHTML = `
            <div class="status-msg status-msg-error">
              <p class="status-msg-body">${t("componentLoadError")}</p>
            </div>`;
        } finally {
          this._details.finish(req);
        }
      },

      showFromLocal(compKey, compInfo, bomResult, trigger = document.activeElement) {
        this._ensureModal();
        // Local render must not be overwritten by a late in-flight response
        this._details.cancel();
        this._open(compInfo.name || compKey, trigger);

        const vulns = compInfo.vulns || [];
        // Compute vuln dep paths from local dependency map
        const vulnComps = Object.entries(bomResult.ComponentInfo || {})
          .filter(([, info]) => (info.vuln_number || 0) > 0)
          .map(([k]) => k);
        const paths = _getVulnDepPaths(compKey, vulnComps, bomResult.Dependency || {});

        this._renderDetails({
          name: compInfo.name || compKey,
          version: compInfo.version,
          vuln_number: compInfo.vuln_number || 0,
          vulns,
          licences: compInfo.licences,
          remediation: compInfo.remediation,
          lev_archive_status: bomResult.report_source?.lev_archive_status,
        }, paths);
      },

      _renderRemediation({ name, version, remediation: r }) {
        const priority = {
          urgent: "remediationUrgent", elevated: "remediationElevated", attention: "remediationAttention",
          review: "remediationReview", routine: "remediationRoutine",
        };
        const percent = new Intl.NumberFormat(State.language, {
          style: "percent", maximumFractionDigits: 2, roundingMode: "trunc",
        });
        function probability(score, partial, cve) {
          if (score == null) return t("scoreUnavailable");
          const value = percent.format(score);
          return (partial ? t("atLeast", value) : value) + (cve ? ` (${cve})` : "");
        }
        function kev(status, ids) {
          if (status === "listed") return [t("kevListed"), ...(ids || [])].join(" · ");
          return t(status === "unlisted" ? "kevUnlisted" : "kevUnknown");
        }
        let nextStep = t(r.upgrade ? "verifyWithScan" : "reviewAdvisory");
        if (r.indirect) nextStep = t("checkParent");
        if (r.priority === "urgent") nextStep = t("checkDeployment") + " " + nextStep;
        if (r.kev_status === "listed" && !r.installed_confirmed) nextStep = t("confirmInstalled");
        const current = r.installed_version || version;
        const scores = [
          "CVSS: " + (r.cvss ?? t("scoreUnavailable")),
          "EPSS: " + probability(r.epss, r.epss_partial, r.epss_cve),
        ];
        if (!r.lev_disabled) scores.push("LEV: " + probability(r.lev, r.lev_partial, r.lev_cve));
        if (r.driver_kev_status === "listed") {
          scores.push(t("knownExploitation"));
        } else {
          scores.push(t(r.lev_disabled ? "enabledMaximum" : "exploitationSignal") + ": " + probability(r.likelihood, !r.likelihood_complete));
        }
        const driverKEV = kev(r.driver_kev_status, r.driver_kev_ids);
        const componentKEV = kev(r.kev_status, r.kev_ids);
        const target = r.upgrade ? `${current} → ${r.upgrade}` : [current, t("noVerifiedVersion")].filter(Boolean).join(" · ");
        return `<section aria-labelledby="remediation-action" class="cd-section cd-remediation">
          <h3 id="remediation-action" class="remediation-label ${r.priority === "urgent" ? "remediation-label-urgent" : "remediation-label-neutral"}">${t(priority[r.priority] || "remediationReview")}</h3>
          <h4 class="cd-subheading">${t("upgradeToTest")}</h4>
          <p class="cd-line cd-target">${esc(r.display_name || name)} · ${esc(target)}</p>
          ${r.upgrade ? `<p class="cd-line cd-note">${esc(t("expectedCoverage", r.covered, r.total))}</p>` : ""}
          ${r.residual_kev?.length ? `<p class="cd-line cd-note">${esc(t("residualKEV", r.residual_kev.join(", ")))}</p>` : ""}
          <h4 class="cd-subheading">${t("confirmFix")}</h4>
          <p class="cd-line">${nextStep}</p>
          <h4 class="cd-subheading">${t("priorityReason")}</h4>
          ${r.driver_id ? `<p class="cd-line cd-note">${esc(t("priorityFinding", r.driver_id))}</p>` : ""}
          <p class="cd-line cd-note">${esc(driverKEV)}</p>
          <p class="cd-line cd-note">${esc(scores.join(" · "))}</p>
          ${componentKEV !== driverKEV ? `<p class="cd-line cd-note">${t("componentKEV")} · ${esc(componentKEV)}</p>` : ""}
        </section>`;
      },

      _renderDetails(comp, vulnDepPaths = []) {
        const { name, version, vuln_number = 0, vulns: _vulns = [],
                remediation, licences, lev_archive_status } = comp;
        const levDisabled = lev_archive_status === "disabled";
        const vulns = _vulns ?? [];

        let html = `
          ${remediation ? this._renderRemediation(comp) : ""}
          <div class="cd-section cd-info">
            <div class="cd-info-item cd-info-name">
              <h3 class="cd-info-label">${t("componentName")}</h3>
              <p class="cd-info-value cd-mono">${esc(name) || "—"}</p>
            </div>
            <div class="cd-info-item cd-info-version">
              <h3 class="cd-info-label">${t("componentVersion")}</h3>
              <p class="cd-info-value cd-mono">${esc(version) || "—"}</p>
            </div>
            <div class="cd-info-item cd-info-license">
              <h3 class="cd-info-label">${t("componentLicense")}</h3>
              <p class="cd-info-value">${esc(licences) || "—"}</p>
            </div>
          </div>`;

        if (vulnDepPaths.length > 0) {
          html += `<div class="cd-section cd-paths">
            <h3 class="cd-small-heading">${t("dependencyVulnPaths")}</h3>
            <div class="cd-path-list">`;
          vulnDepPaths.forEach((path, i) => {
            html += `<div class="cd-path">
              <div class="cd-path-caption">${t("vulnerablePath", i + 1)}</div>
              <div class="cd-path-chain">
                ${path.path.map((p, j) => {
                  const arrow = j > 0 ? `<span aria-hidden="true" class="cd-path-arrow">→</span>` : "";
                  const vuln = p === path.end;
                  return `<span class="cd-path-hop">${arrow}<span class="cd-path-node${vuln ? " cd-path-node-end" : ""}">${esc(p)}${vuln ? ` ${t("vulnerableComponent")}` : ""}</span></span>`;
                }).join("")}
              </div>
            </div>`;
          });
          html += `</div></div>`;
        }

        html += `<div class="cd-vulns">
          <div class="cd-count-row">
            <h3 class="cd-count-title">${t("vulnerabilityCount")}</h3>
            <span class="cd-count">${vuln_number}</span>
          </div>`;

        if (vulns.length > 0) {
          if (levDisabled) {
            html += `<p class="cd-lev-note">${t("levDisabled")}</p>`;
          }
          vulns.forEach((vuln, i) => {
            const severity  = _severityFromCvss(vuln.cvss_score);
            const sevClass  = _severityClass(severity);
            html += `
              <div class="cd-vuln">
                <button type="button" class="cd-vuln-header"
                        data-vuln-id="${i}" aria-controls="vuln-body-${i}" aria-expanded="false">
                  <svg aria-hidden="true" id="vuln-chevron-${i}" xmlns="http://www.w3.org/2000/svg" class="cd-vuln-chevron" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                    <path d="M4.5 2.5L8 6l-3.5 3.5" />
                  </svg>
                  <span class="cd-vuln-main">
                    <span class="cd-vuln-id">${esc(vuln.id) || t("vulnerabilityId")}</span>
                    <span class="cd-vuln-tags">
                      ${vuln.cvss_score ? `<span class="cd-chip">CVSS: ${esc(vuln.cvss_score)}</span>` : ""}
                      ${vuln.epss       ? `<span class="cd-chip">EPSS: ${vuln.epss_partial ? esc(t("epssLowerBound", vuln.epss)) : esc(vuln.epss)}</span>` : ""}
                      ${levDisabled ? "" : `<span class="cd-chip">LEV: ${vuln.lev ? (vuln.lev_partial ? esc(t("atLeast", vuln.lev)) : esc(vuln.lev)) : t("levUnavailable")}</span>`}
                      <span class="${sevClass}">${t("severity" + severity)}</span>
                    </span>
                  </span>
                </button>
                <div id="vuln-body-${i}" class="cd-vuln-body hidden">
                  ${vuln.summary           ? `<div class="cd-block"><h4 class="cd-block-heading">${t("summary")}</h4><p class="cd-block-text">${esc(vuln.summary)}</p></div>` : ""}
                  ${vuln.details           ? `<div class="cd-block"><h4 class="cd-block-heading">${t("details")}</h4><div class="cd-block-text cd-markdown">${_renderMarkdown(vuln.details)}</div></div>` : ""}
                  ${vuln.suggest_fix_version  ? `<div class="cd-block"><h4 class="cd-block-heading">${t("fixVersion")}</h4><p class="cd-block-text cd-fix-version">${esc(vuln.suggest_fix_version)}</p></div>` : ""}
                  ${vuln.other_fix_versions   ? `<div class="cd-block"><h4 class="cd-block-heading">${t("otherFixVersions")}</h4><p class="cd-block-text cd-other-versions">${esc(vuln.other_fix_versions)}</p></div>` : ""}
                </div>
              </div>`;
          });
        } else {
          html += `<div class="status-msg status-msg-info cd-empty">${t("noVulnerabilitiesFound")}</div>`;
        }

        html += "</div>";
        document.getElementById("component-modal-content").innerHTML = html;
      },
    };
