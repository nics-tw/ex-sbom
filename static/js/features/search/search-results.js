// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { formatCvss } from "../../shared/format.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SEARCH RESULTS — categories, order and markup of the loaded result
    // ═══════════════════════════════════════════════════════════════════════════
    // The service sends hits in no fixed order (Go map iteration), so the panel
    // sorts them: vulnerability hits first, then component hits; vulnerability
    // hits by CVSS and component hits by their number of findings, both high to
    // low; then version (newest-looking name first), component and identifier.
    const searchCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
    const searchText = value => String(value ?? "");

    export function searchCategory(result) {
      return result?.match_type === "vuln" ? "vuln" : "component";
    }

    // Counts for the pills: the whole loaded result, whatever pill is selected.
    export function searchCounts(results) {
      const counts = { all: results.length, component: 0, vuln: 0 };
      for (const result of results) counts[searchCategory(result)] += 1;
      return counts;
    }

    export function filterSearchResults(results, category) {
      return category === "component" || category === "vuln"
        ? results.filter(result => searchCategory(result) === category)
        : results;
    }

    function searchWeight(result) {
      if (searchCategory(result) === "component") return Number(result.vuln_count) || 0;
      const cvss = formatCvss(result.cvss_score);
      return cvss == null ? -1 : Number(cvss);
    }

    function searchExactKey(result) {
      return [result.sbom, result.component, result.version, result.vuln_id, result.vuln_summary, result.cvss_score, result.level]
        .map(searchText).join("\u0000");
    }

    export function sortSearchResults(results) {
      const rank = result => searchCategory(result) === "vuln" ? 0 : 1;
      return [...results].sort((a, b) =>
        rank(a) - rank(b) ||
        searchWeight(b) - searchWeight(a) ||
        searchCollator.compare(searchText(b.sbom), searchText(a.sbom)) ||
        searchCollator.compare(searchText(a.component), searchText(b.component)) ||
        searchCollator.compare(searchText(a.vuln_id), searchText(b.vuln_id)) ||
        (searchExactKey(a) < searchExactKey(b) ? -1 : searchExactKey(a) > searchExactKey(b) ? 1 : 0));
    }

    const SEARCH_CHECK_ICON = `<svg aria-hidden="true" focusable="false" class="search-pill-check" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5 5.75 10.25 11 4.5" /></svg>`;

    // The category pills: radios in a fieldset (one Tab stop, arrows move).
    export function searchFilterHtml(counts, category) {
      const pill = (value, key) => `
          <label class="search-pill">
            <input type="radio" name="search-category" value="${value}" class="site-visually-hidden"${category === value ? " checked" : ""} />
            ${SEARCH_CHECK_ICON}<span>${esc(t(key, counts[value]))}</span>
          </label>`;
      return `<fieldset class="search-filter">
          <legend class="site-visually-hidden">${esc(t("searchFilterLegend"))}</legend>
          ${pill("all", "searchFilterAll")}${pill("component", "searchFilterComponents")}${pill("vuln", "searchFilterVulns")}
        </fieldset>`;
    }

    // One button per hit. A hit carries one marker: its own known vulnerability,
    // else a vulnerable dependency (the topology list's precedence).
    function searchRowHtml(result) {
      const vuln = searchCategory(result) === "vuln";
      const type = `[${t(vuln ? "searchVulnMatch" : "searchComponentMatch")}]`;
      const level = Number(result.level) === 0 ? t("rootLevel") : t("level", result.level);
      const name = [result.component, result.version].filter(Boolean).join(" ");
      const marker = result.has_vuln ? ["direct", t("topologyVulnerableComponent")]
        : result.has_vuln_dep ? ["dependency", t("topologyVulnerableDependency")]
        : null;
      let detail;
      if (vuln) {
        const cvss = formatCvss(result.cvss_score);
        detail = [result.vuln_id || t("noIdentifier"), cvss != null && `CVSS ${cvss}`, result.vuln_summary].filter(Boolean).join(" · ");
      } else {
        detail = t("vulnerabilities", result.vuln_count ?? 0);
      }
      return `
        <li>
          <button type="button" class="search-row" aria-haspopup="dialog" data-action="show-component"
                  data-sbom="${esc(result.sbom)}" data-component="${esc(result.component)}">
            <span class="search-row-top">
              <span class="search-row-meta">
                <span class="search-type">${esc(type)}</span>
                <span class="search-name">${esc(name)}</span>
                <span class="search-level">${esc(level)}</span>
                <span class="search-sbom">${esc(t("searchInVersion", result.sbom))}</span>
              </span>
              ${marker ? `<span class="result-status result-status-${marker[0]}">${esc(marker[1])}</span>` : ""}
            </span>
            <span class="search-detail">${esc(detail)}</span>
          </button>
        </li>`;
    }

    // The list for the selected pill; a pill without rows shows the no-result box.
    export function searchResultsHtml(results) {
      if (!results.length) return `<p class="status-msg status-msg-info search-message">${esc(t("searchNoResults"))}</p>`;
      return `<ul role="list" class="search-list">${results.map(searchRowHtml).join("")}</ul>`;
    }
