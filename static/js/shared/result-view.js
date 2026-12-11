// SPDX-License-Identifier: MIT

import { t } from "./i18n.js";
import { esc } from "./dom.js";

// Render completed search and diff results. Request handlers own when to update the view.
export const ResultView = {
  _diffScroll: new WeakMap(),
  search(container, clearBtn, data) {
    if (!data || data.total === 0) {
      container.innerHTML = `<p class="status-msg status-msg-info search-message">${t("searchNoResults")}</p>`;
      container.classList.remove("hidden");
      clearBtn.classList.remove("hidden");
      return;
    }

    const rows = data.results.map(r => {
      const typeBadge = r.match_type === "component"
        ? `<span class="cd-chip search-chip">${t("searchComponentMatch")}</span>`
        : `<span class="cd-chip search-chip">CVE</span>`;
      const levelLabel = r.level === 0 ? t("rootLevel") : esc(t("level", r.level));
      const levelBadge = `<span class="cd-chip search-chip">${levelLabel}</span>`;
      const vulnInfo = r.match_type === "vuln"
        ? `<span class="search-cve">${esc(r.vuln_id)}${r.cvss_score ? " · CVSS " + esc(r.cvss_score) : ""}</span>
           <span class="search-desc">${esc(r.vuln_summary) || ""}</span>`
        : `<span class="search-meta">${esc(t("vulnerabilities", r.vuln_count ?? 0))}</span>`;
      // Use data attributes for event delegation (no inline onclick)
      const safeSbom = esc(r.sbom);
      const safeComp = esc(r.component);
      return `
        <li class="search-item">
          <button type="button" class="search-row"
                  aria-haspopup="dialog" data-action="show-component" data-sbom="${safeSbom}" data-component="${safeComp}">
            <span class="search-row-title">
              <span class="search-name">${safeComp}</span>
              <span class="search-version">${esc(r.version) || ""}</span>
            </span>
            <span class="search-sbom">${safeSbom}</span>
            <span class="search-chips">${typeBadge}${levelBadge}</span>
            ${this._vulnerabilityStatus(r)}
            ${vulnInfo}
          </button>
        </li>`;
    }).join("");

    container.innerHTML = `<ul role="list" class="search-list">${rows}</ul>`;
    container.classList.remove("hidden");
    clearBtn.classList.remove("hidden");
  },

  _versionCell(ver, sbomName, compKey, compName) {
    if (!ver || !sbomName) return "";
    return `<button type="button" class="diff-version"
                   aria-haspopup="dialog" aria-label="${esc(t("diffVersionDetails", ver, compName, sbomName))}"
                   data-action="show-component" data-sbom="${esc(sbomName)}" data-component="${esc(compKey)}">${esc(ver)}</button>`;
  },

  _vulnerabilityStatus(result) {
    return [
      result.has_vuln && ["direct", t("topologyVulnerableComponent")],
      result.has_vuln_dep && ["dependency", t("topologyVulnerableDependency")],
    ].filter(Boolean).map(([kind, status]) => `<span class="result-status result-status-${kind}">${status}</span>`).join("");
  },

  // One side of a comparison row: change sign, component, version link, vulnerability count.
  _diffCell(r, type, version, sbomName, compKey, vulns) {
    const sign = { added: "+", removed: "−", changed: "~" }[type];
    const label = { added: "diffAdded", removed: "diffRemoved", changed: "diffChanged" }[type];
    const component = `<span class="diff-name">${esc(r.name)}</span>` + this._vulnerabilityStatus(r);
    return `<td class="diff-cell diff-cell-${type}">
        <div class="diff-cell-inner">
          <span class="diff-sign diff-sign-${type}" aria-hidden="true">${sign}</span>
          <div class="diff-component"><span class="site-visually-hidden">${t(label)} </span>${component}</div>
          <div class="diff-cell-end">
            ${this._versionCell(version, sbomName, compKey, r.name)}
            <span class="diff-vulns">${esc(vulns ?? 0)}<span class="site-visually-hidden"> ${t("diffVulns")}</span></span>
          </div>
        </div>
      </td>`;
  },

  _diffRow(r, type, sbomA, sbomB) {
    const empty = `<td class="diff-cell diff-cell-empty"></td>`;
    if (type === "added") {
      return `<tr class="diff-row diff-row-added">${empty}${this._diffCell(r, "added", r.version_b, sbomB, r.name, r.vulns_b)}</tr>`;
    }
    if (type === "removed") {
      return `<tr class="diff-row diff-row-removed">${this._diffCell(r, "removed", r.version_a, sbomA, r.name, r.vulns_a)}${empty}</tr>`;
    }
    // changed
    return `<tr class="diff-row diff-row-changed">${this._diffCell(r, "changed", r.version_a, sbomA, r.name, r.vulns_a)}${this._diffCell(r, "changed", r.version_b, sbomB, r.key_b ?? r.name, r.vulns_b)}</tr>`;
  },

  diff(resultEl, data, sbomA, sbomB, { preserveView = false } = {}) {
    const regions = () => resultEl.querySelectorAll("details > [role=region]");
    const state = new Map();
    if (preserveView) {
      for (const region of regions()) {
        state.set(region.getAttribute("aria-labelledby"), {
          open: region.parentElement.open,
          // A closed disclosure does not expose a usable scroll offset.
          scrollLeft: region.parentElement.open ? region.scrollLeft : this._diffScroll.get(region),
        });
      }
    }
    const byLevel  = data.by_level || {};
    const levels   = Object.keys(byLevel).map(Number).sort((a, b) => a - b);

    let totalAdded = 0, totalRemoved = 0, totalChanged = 0;
    for (const level of levels) {
      const ld = byLevel[level];
      totalAdded   += ld.added?.length   || 0;
      totalRemoved += ld.removed?.length || 0;
      totalChanged += ld.changed?.length || 0;
    }
    const anyChanges = totalAdded + totalRemoved + totalChanged > 0;

    if (!anyChanges) {
      resultEl.innerHTML = `<p class="status-msg status-msg-info">${t("diffNoChanges")}</p>`;
      return;
    }

    // A change count: the sign carries the meaning, its colour only repeats it.
    const mark = (type, sign, n, cls) => `<span class="${cls}"><span class="diff-sign diff-sign-${type}">${sign}</span>${n}</span>`;

    // Summary bar
    let html = `<div class="diff-summary">
      <span class="diff-summary-text">${t("diffSummary", totalAdded, totalRemoved, totalChanged)}</span>
      <span class="diff-legend">
        ${totalAdded   ? mark("added", "+", totalAdded, "diff-legend-item") : ""}
        ${totalRemoved ? mark("removed", "−", totalRemoved, "diff-legend-item") : ""}
        ${totalChanged ? mark("changed", "~", totalChanged, "diff-legend-item") : ""}
      </span>
    </div>`;

    const chevron = `<span class="diff-chevron" aria-hidden="true"><svg xmlns="http://www.w3.org/2000/svg" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M4.5 2.5L8 6l-3.5 3.5" /></svg></span>`;

    for (const level of levels) {
      const ld = byLevel[level];
      const nA = ld.added?.length || 0, nR = ld.removed?.length || 0, nC = ld.changed?.length || 0;
      const total = nA + nR + nC;
      const va = ld.total_vulns_a ?? 0, vb = ld.total_vulns_b ?? 0;
      if (!total && va === vb) continue;
      const captionId = `diff-level-caption-${level}`;

      // Merge all rows into a unified list: removed first, then changed, then added
      let rows = "";
      (ld.removed || []).forEach(r => { rows += this._diffRow(r, "removed", sbomA, sbomB); });
      (ld.changed || []).forEach(r => { rows += this._diffRow(r, "changed", sbomA, sbomB); });
      (ld.added   || []).forEach(r => { rows += this._diffRow(r, "added",   sbomA, sbomB); });

      // Badge counts
      const badges = [
        nA ? mark("added", "+", nA, "cd-chip diff-chip") : "",
        nR ? mark("removed", "−", nR, "cd-chip diff-chip") : "",
        nC ? mark("changed", "~", nC, "cd-chip diff-chip") : "",
      ].filter(Boolean).join(" ");

      const levelSummary = `<span class="diff-group-title">${t("diffLevel")} ${level}</span>
        <span class="diff-group-counts" aria-hidden="true">${badges}</span>
        ${total ? `<span class="site-visually-hidden">${t("diffSummary", nA, nR, nC)}</span>` : ""}
        <span class="diff-group-vulns">${t("diffVulns")}: <span class="diff-vulns-before">${va}</span> → ${vb}</span>`;
      html += total ? `
        <details class="diff-group" open>
          <summary class="diff-group-header">${chevron}${levelSummary}</summary>
          <div class="diff-scroll" role="region" aria-labelledby="${captionId}" tabindex="0">
            <table class="diff-table">
              <caption id="${captionId}" class="site-visually-hidden">${t("diffTableCaption", level)}</caption>
              <thead>
                <tr>
                  <th scope="col" class="diff-th">${esc(sbomA)}</th>
                  <th scope="col" class="diff-th">${esc(sbomB)}</th>
                </tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </details>` : `<div class="diff-group"><div class="diff-group-header diff-group-header-static">${levelSummary}</div></div>`;
    }

    resultEl.innerHTML = html;
    for (const region of regions()) {
      const disclosure = region.parentElement;
      const previous = state.get(region.getAttribute("aria-labelledby"));
      if (previous) {
        disclosure.open = previous.open;
        if (previous.scrollLeft !== undefined) this._diffScroll.set(region, previous.scrollLeft);
        if (disclosure.open) region.scrollLeft = previous.scrollLeft ?? 0;
      }
      region.addEventListener("scroll", () => {
        if (disclosure.open) this._diffScroll.set(region, region.scrollLeft);
      });
      disclosure.addEventListener("toggle", () => {
        if (disclosure.open && this._diffScroll.has(region)) region.scrollLeft = this._diffScroll.get(region);
      });
    }
  },
};
