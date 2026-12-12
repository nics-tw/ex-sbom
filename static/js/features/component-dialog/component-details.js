// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { _severityFromCvss, _severityClass, _renderMarkdown, formatPercent, formatCvss } from "../../shared/format.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPONENT DETAILS — the HTML of the details (remediation, basic fields,
    // dependency paths, findings), the same for the centred dialog and the
    // drawer of a version tab, and the behaviour inside it (open a finding,
    // show its full text, show all paths, retry). `prefix` keeps element ids
    // unique when both show details at once; the dialog uses none.
    // ═══════════════════════════════════════════════════════════════════════════

    // Paths shown before 「顯示所有 N 條路徑」; text lines of an advisory's
    // details shown before 「顯示完整內容」.
    const PATHS_SHOWN = 3;
    const DETAILS_LINES = 6;

    // "x%" or "at least x%"; null when the value is missing.
    function probabilityText(value, lowerBound) {
      const text = formatPercent(value, { lowerBound });
      return text == null ? null : lowerBound ? t("atLeast", text) : text;
    }

    // ── Remediation ──────────────────────────────────────────────────────────

    export function remediationHtml({ name, version, remediation: r }, prefix = "") {
      const priority = {
        urgent: "remediationUrgent", elevated: "remediationElevated", attention: "remediationAttention",
        review: "remediationReview", routine: "remediationRoutine",
      };
      // The CVE a score came from is named only when it is not the deciding finding.
      function probability(score, partial, cve) {
        const text = probabilityText(score, partial) ?? t("scoreUnavailable");
        return cve && cve !== r.driver_id ? `${text} (${cve})` : text;
      }
      function kev(status, ids) {
        if (status === "listed") return [t("kevListed"), ...(ids || [])].join(" · ");
        return t(status === "unlisted" ? "kevUnlisted" : "kevUnknown");
      }
      const sentences = [t(r.upgrade ? "verifyWithScan" : "reviewAdvisory")];
      if (r.indirect) sentences[0] = t("checkParent");
      if (r.priority === "urgent") sentences.unshift(t("checkDeployment"));
      if (r.kev_status === "listed" && !r.installed_confirmed) sentences.splice(0, sentences.length, t("confirmInstalled"));

      const current = r.installed_version || version;
      const target = r.upgrade
        ? `${current || t("noData")} → ${r.upgrade}`
        : [current, t("noVerifiedVersion")].filter(Boolean).join(" · ");
      const coverage = [];
      if (r.upgrade && Number.isFinite(r.covered) && Number.isFinite(r.total)) coverage.push(t("expectedCoverage", r.covered, r.total));
      if (r.residual_kev?.length) coverage.push(t("residualKEV", r.residual_kev.join(", ")));

      // HTML parts: 「已知遭利用（CISA KEV）」 is kept on one line.
      const scores = [
        esc("CVSS: " + (formatCvss(r.cvss) ?? t("scoreUnavailable"))),
        esc("EPSS: " + probability(r.epss, r.epss_partial, r.epss_cve)),
      ];
      if (!r.lev_disabled) scores.push(esc("LEV: " + probability(r.lev, r.lev_partial, r.lev_cve)));
      if (r.driver_kev_status === "listed") {
        scores.push(`<span class="cd-keep">${esc(t("knownExploitation"))}</span>`);
      } else {
        scores.push(esc(t(r.lev_disabled ? "enabledMaximum" : "exploitationSignal") + ": " + (probabilityText(r.likelihood, !r.likelihood_complete) ?? t("scoreUnavailable"))));
      }
      const driverKEV = kev(r.driver_kev_status, r.driver_kev_ids);
      const componentKEV = kev(r.kev_status, r.kev_ids);
      // The deciding line names the finding once: its own id is not repeated in the KEV part.
      const deciding = [
        r.driver_id ? t("priorityFinding", r.driver_id) : "",
        kev(r.driver_kev_status, (r.driver_kev_ids || []).filter(id => id !== r.driver_id)),
      ].filter(Boolean).join(" · ");

      return `<section aria-labelledby="${prefix}remediation-action" class="cd-remediation">
        <h3 id="${prefix}remediation-action" class="remediation-label ${r.priority === "urgent" ? "remediation-label-urgent" : "remediation-label-neutral"}">${t(priority[r.priority] || "remediationReview")}</h3>
        <h4 class="cd-subheading">${t("upgradeToTest")}</h4>
        <p class="cd-line cd-target">${esc([r.display_name || name, target].filter(Boolean).join(" · "))}</p>
        ${coverage.length ? `<p class="cd-line cd-note">${esc(coverage.join(" · "))}</p>` : ""}
        <h4 class="cd-subheading">${t("confirmFix")}</h4>
        <p class="cd-line">${esc(sentences.join(t("sentenceGap")))}</p>
        <h4 class="cd-subheading">${t("priorityReason")}</h4>
        <div class="cd-reason">
          <p class="cd-line cd-note">${esc(deciding)}</p>
          <p class="cd-line cd-note">${scores.join(" · ")}</p>
          ${componentKEV !== driverKEV ? `<p class="cd-line cd-note">${t("componentKEV")} · ${esc(componentKEV)}</p>` : ""}
        </div>
      </section>`;
    }

    // ── Basic fields ─────────────────────────────────────────────────────────

    function infoItem(label, value) {
      const present = value != null && String(value).trim() !== "";
      const shown = present ? esc(value) : t("noData");
      return `<div class="cd-info-item">
            <h3 class="cd-info-label">${label}</h3>
            <p class="cd-info-value${present ? "" : " cd-missing"}"${present ? ` title="${esc(value)}"` : ""}>${shown}</p>
          </div>`;
    }

    // ── Dependency paths ─────────────────────────────────────────────────────

    // The paths section: the cards (the first three, then a toggle for the
    // rest), or a failure with 「重試」, or "loading" while a retry runs. No
    // section at all when the component has no path.
    export function pathsHtml(paths, prefix = "", { failed = false, loading = false } = {}) {
      if (!failed && !loading && !paths?.length) return "";
      const heading = `<h3 id="${prefix}paths-heading" class="cd-small-heading" tabindex="-1">${t("dependencyVulnPaths")}</h3>`;
      let body;
      if (loading) {
        body = `<p class="status-msg status-msg-loading">${t("loading")}</p>`;
      } else if (failed) {
        body = `<div class="status-msg status-msg-error cd-error">
            <p class="status-msg-body" role="alert">${t("pathsLoadError")}</p>
            <button type="button" class="control-secondary cd-retry" data-action="retry-paths">${t("retry")}</button>
          </div>`;
      } else {
        const cards = paths.map((path, i) => `<li class="cd-path${i >= PATHS_SHOWN ? " hidden" : ""}"${i >= PATHS_SHOWN ? " data-extra-path" : ""}>
              <span class="cd-path-caption">${t("vulnerablePath", i + 1)}</span>
              <span class="cd-path-chain">${(path.path || []).map((node, j) => {
                const arrow = j > 0 ? `<span aria-hidden="true" class="cd-path-arrow">→</span>` : "";
                const text = node === path.end ? t("vulnerableNode", node) : node;
                return `<span class="cd-path-hop">${arrow}<span class="cd-path-node">${esc(text)}</span></span>`;
              }).join("")}</span>
            </li>`).join("");
        const more = paths.length > PATHS_SHOWN
          ? `<button type="button" class="cd-link-button" data-action="toggle-paths" data-count="${paths.length}"
                aria-controls="${prefix}path-list" aria-expanded="false">${t("showAllPaths", paths.length)}</button>`
          : "";
        body = `<ul id="${prefix}path-list" class="cd-path-list">${cards}</ul>${more}`;
      }
      return `<section class="cd-paths" aria-labelledby="${prefix}paths-heading">${heading}${body}</section>`;
    }

    // ── Findings ─────────────────────────────────────────────────────────────

    function scoreCell(kind, label, text, missing) {
      const value = text == null
        ? `<span class="cd-score-value cd-missing">${esc(missing)}</span>`
        : `<span class="cd-score-value">${text}</span>`;
      return `<span class="cd-score cd-score-${kind}"><span class="cd-score-label">${label}</span> ${value}</span>`;
    }

    // A score as HTML: the number in the mono face, 「至少」/"At least" in the
    // text face (narrower, so the value stays inside its column). null if missing.
    function probabilityHtml(value, lowerBound) {
      const number = formatPercent(value, { lowerBound });
      if (number == null) return null;
      if (!lowerBound) return esc(number);
      const [before, after = ""] = t("atLeast", "\u0000").split("\u0000");
      const word = text => text.trim() ? `<span class="cd-score-word">${esc(text.trim())}</span>` : "";
      return [word(before), esc(number), word(after)].filter(Boolean).join(" ");
    }

    function block(heading, content, extra = "") {
      return `<div class="cd-block${extra}"><h4 class="cd-block-heading">${heading}</h4>${content}</div>`;
    }

    function findingHtml(vuln, i, prefix, levDisabled) {
      const cvss = formatCvss(vuln.cvss_score);
      const severity = _severityFromCvss(cvss ?? "");
      const cells = [
        scoreCell("cvss", "CVSS", cvss == null ? null : esc(cvss), t("noData")),
        scoreCell("epss", "EPSS", probabilityHtml(vuln.epss, vuln.epss_partial), t("noData")),
      ];
      if (!levDisabled) cells.push(scoreCell("lev", "LEV", probabilityHtml(vuln.lev, vuln.lev_partial), t("levUnavailable")));
      const id = vuln.id ? `<span class="cd-vuln-id">${esc(vuln.id)}</span>` : `<span class="cd-vuln-id cd-missing">${t("noIdentifier")}</span>`;

      const blocks = [];
      if (vuln.summary) blocks.push(block(t("summary"), `<p class="cd-block-text">${esc(vuln.summary)}</p>`));
      if (vuln.details) {
        blocks.push(block(t("details"), `<div id="${prefix}vuln-details-${i}" class="cd-block-text cd-markdown">${_renderMarkdown(vuln.details)}</div>
                <button type="button" class="cd-link-button cd-details-toggle hidden" data-action="toggle-details"
                        aria-controls="${prefix}vuln-details-${i}" aria-expanded="false">${t("showFullText")}</button>`, " cd-details"));
      }
      if (vuln.suggest_fix_version) blocks.push(block(t("fixVersion"), `<p class="cd-block-text cd-fix-version">${esc(vuln.suggest_fix_version)}</p>`));
      if (vuln.other_fix_versions) blocks.push(block(t("otherFixVersions"), `<p class="cd-block-text cd-other-versions">${esc(vuln.other_fix_versions)}</p>`));
      if (!blocks.length) blocks.push(`<p class="cd-block-text">${t("noAdvisoryText")}</p>`);

      return `
            <div class="cd-vuln">
              <button type="button" class="cd-vuln-header"
                      data-vuln-id="${i}" aria-controls="${prefix}vuln-body-${i}" aria-expanded="false">
                <svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" class="cd-vuln-chevron" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M4.5 2.5L8 6l-3.5 3.5" />
                </svg>
                <span class="cd-vuln-main">
                  <span class="cd-vuln-line">${id} <span class="${_severityClass(severity)}">${t("severity" + severity)}</span></span>
                  <span class="cd-scores">${cells.join(" ")}</span>
                </span>
              </button>
              <div id="${prefix}vuln-body-${i}" class="cd-vuln-body hidden">
                ${blocks.join("\n                ")}
              </div>
            </div>`;
    }

    // ── The whole content ────────────────────────────────────────────────────

    // comp: the component as the API returns it. paths: its dependency paths.
    // pathsFailed: the path request failed (the rest is shown as usual).
    export function detailsHtml(comp, vulnDepPaths = [], prefix = "", { pathsFailed = false } = {}) {
      const { name, version, vulns: list, remediation, licences, lev_archive_status } = comp;
      const levDisabled = lev_archive_status === "disabled";
      const vulns = Array.isArray(list) ? list : [];

      let html = `<div class="cd-content">
        ${remediation ? remediationHtml(comp, prefix) : ""}
        <div class="cd-info">
          ${infoItem(t("componentName"), name)}
          ${infoItem(t("componentVersion"), version)}
          ${infoItem(t("componentLicense"), licences)}
        </div>
        ${pathsHtml(vulnDepPaths, prefix, { failed: pathsFailed })}
        <div class="cd-count-row">
          <h3 class="cd-count-title">${t("vulnerabilityCount")}</h3>
          <span class="cd-count">${t("findingCount", vulns.length)}</span>
        </div>`;
      if (vulns.length > 0) {
        if (levDisabled) html += `<p class="cd-lev-note">${t("levDisabled")}</p>`;
        html += vulns.map((vuln, i) => findingHtml(vuln || {}, i, prefix, levDisabled)).join("");
      } else {
        html += `<div class="status-msg status-msg-info">${t("noVulnerabilitiesFound")}</div>`;
      }
      return html + "</div>";
    }

    // The failure of the whole details, with 「重試」.
    export function detailsErrorHtml() {
      return `<div class="status-msg status-msg-error cd-error">
          <p class="status-msg-body">${t("componentLoadError")}</p>
          <button type="button" class="control-secondary cd-retry" data-action="retry-details">${t("retry")}</button>
        </div>`;
    }

    // ── Behaviour inside the content ─────────────────────────────────────────

    // Clips an advisory's details at the bottom of its sixth text line, measured
    // from the rendered lines (headings and code lines count); no toggle when
    // the text is short. Runs only while the finding is open (needs layout).
    function clampDetails(details) {
      const text = details.querySelector?.(".cd-markdown");
      const toggle = details.querySelector?.(".cd-details-toggle");
      if (!text || !toggle || !text.getClientRects?.().length) return;
      const expanded = toggle.getAttribute("aria-expanded") === "true";
      text.style.maxBlockSize = "";
      const bottoms = [];
      const walker = document.createTreeWalker(text, 4 /* NodeFilter.SHOW_TEXT */);
      const range = document.createRange();
      for (let node = walker.nextNode(); node && bottoms.length <= DETAILS_LINES; node = walker.nextNode()) {
        range.selectNodeContents(node);
        for (const rect of range.getClientRects()) {
          if (!rect.width) continue;
          const last = bottoms[bottoms.length - 1];
          // A new line starts below the previous line's middle.
          if (last == null || rect.top >= last.top + (last.bottom - last.top) / 2) bottoms.push({ top: rect.top, bottom: rect.bottom });
          else last.bottom = Math.max(last.bottom, rect.bottom);
        }
      }
      const long = bottoms.length > DETAILS_LINES;
      toggle.classList.toggle("hidden", !long);
      text.classList.toggle("cd-markdown-clipped", long && !expanded);
      if (long && !expanded) {
        const top = text.getBoundingClientRect().top;
        text.style.maxBlockSize = `${Math.ceil(bottoms[DETAILS_LINES - 1].bottom - top)}px`;
      }
    }

    function clampOpenDetails(container) {
      container.querySelectorAll(".cd-vuln-body:not(.hidden) .cd-details").forEach(clampDetails);
    }

    function setDetailsExpanded(toggle, expanded) {
      toggle.setAttribute("aria-expanded", String(expanded));
      toggle.textContent = t(expanded ? "collapseText" : "showFullText");
      clampDetails(toggle.closest(".cd-details"));
    }

    function setPathsExpanded(toggle, expanded) {
      toggle.setAttribute("aria-expanded", String(expanded));
      toggle.textContent = expanded ? t("showFewerPaths") : t("showAllPaths", toggle.dataset.count);
      toggle.closest(".cd-paths")?.querySelectorAll("[data-extra-path]").forEach(card => card.classList.toggle("hidden", !expanded));
    }

    function setFindingOpen(header, open) {
      const body = document.getElementById(header.getAttribute("aria-controls"));
      if (!body) return;
      body.classList.toggle("hidden", !open);
      // The chevron turns via CSS on [aria-expanded].
      header.setAttribute("aria-expanded", String(open));
      if (open) body.querySelectorAll(".cd-details").forEach(clampDetails);
    }

    // A component with a single finding shows it open when its details load:
    // there is nothing to scan first, so the extra press only costs time. With
    // two or more, all stay collapsed. Call it after the first render only; a
    // new render for a language change keeps what the reader opened or closed.
    export function openSingleFinding(container) {
      const headers = container.querySelectorAll("[data-vuln-id]");
      if (headers.length === 1) setFindingOpen(headers[0], true);
    }

    // Delegated, so the container can be filled again. handlers.retryDetails /
    // handlers.retryPaths run the container's requests again.
    export function bindDetails(container, handlers = {}) {
      container.addEventListener("click", e => {
        const action = e.target.closest?.("[data-action]");
        if (action && container.contains(action)) {
          if (action.dataset.action === "toggle-details") setDetailsExpanded(action, action.getAttribute("aria-expanded") !== "true");
          else if (action.dataset.action === "toggle-paths") setPathsExpanded(action, action.getAttribute("aria-expanded") !== "true");
          else if (action.dataset.action === "retry-details") handlers.retryDetails?.();
          else if (action.dataset.action === "retry-paths") handlers.retryPaths?.();
          return;
        }
        const header = e.target.closest?.("[data-vuln-id]");
        if (header) setFindingOpen(header, header.getAttribute("aria-expanded") !== "true");
      });
      // Keyboard focus reaching a link in the clipped part shows the full text.
      container.addEventListener("focusin", e => {
        const text = e.target.closest?.(".cd-markdown-clipped");
        const toggle = text?.closest(".cd-details")?.querySelector(".cd-details-toggle");
        if (toggle) setDetailsExpanded(toggle, true);
      });
      // The clip follows the width (drawer, dialog, window size).
      if (typeof ResizeObserver === "function") {
        let width = 0;
        new ResizeObserver(([entry]) => {
          if (Math.round(entry.contentRect.width) === width) return;
          width = Math.round(entry.contentRect.width);
          clampOpenDetails(container);
        }).observe(container);
      }
    }

    // What the reader opened, to keep across a new render (language change).
    export function captureDetailsState(container) {
      const ids = selector => Array.from(container.querySelectorAll(selector), el => el.id || el.getAttribute("aria-controls"));
      return {
        open: Array.from(container.querySelectorAll("[data-vuln-id][aria-expanded='true']"), header => header.dataset.vulnId),
        fullText: ids(".cd-details-toggle[aria-expanded='true']"),
        allPaths: Boolean(container.querySelector("[data-action='toggle-paths'][aria-expanded='true']")),
      };
    }

    export function restoreDetailsState(container, state) {
      for (const id of state.open) {
        const header = container.querySelector(`[data-vuln-id="${id}"]`);
        if (header) setFindingOpen(header, true);
      }
      for (const id of state.fullText) {
        const toggle = container.querySelector(`.cd-details-toggle[aria-controls="${id}"]`);
        if (toggle) setDetailsExpanded(toggle, true);
      }
      const paths = container.querySelector("[data-action='toggle-paths']");
      if (paths && state.allPaths) setPathsExpanded(paths, true);
    }
