// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { formatCvss, formatPercent, _severityFromCvss, _severityClass } from "../../shared/format.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // COMPARISON TABLE — pure helpers and the markup of a loaded comparison
    // ═══════════════════════════════════════════════════════════════════════════
    const COMPARE_TYPES = ["removed", "changed", "added"];
    const COMPARE_SIGNS = { added: "+", removed: "−", changed: "~" };
    const COMPARE_LABELS = { added: "diffAdded", removed: "diffRemoved", changed: "diffChanged" };
    const compareCollator = new Intl.Collator("en", { numeric: true, sensitivity: "base" });

    // Rows arrive in no fixed order (the service builds them from maps). Sort by
    // name, then by the exact text and the versions, so equal names stay stable.
    export function compareRowOrder(x, y) {
      const name = v => String(v ?? "");
      return compareCollator.compare(name(x.name), name(y.name)) ||
        (name(x.name) < name(y.name) ? -1 : name(x.name) > name(y.name) ? 1 : 0) ||
        compareCollator.compare(name(x.version_a), name(y.version_a)) ||
        compareCollator.compare(name(x.version_b), name(y.version_b)) ||
        compareCollator.compare(name(x.key_b), name(y.key_b));
    }

    // The levels of a comparison in ascending order, each with its rows:
    // removed, changed, added, and by name within each type.
    export function compareLevels(data) {
      const byLevel = data?.by_level ?? {};
      return Object.keys(byLevel).map(Number).filter(Number.isFinite).sort((a, b) => a - b).map(level => {
        const ld = byLevel[level] ?? {};
        const rows = COMPARE_TYPES.flatMap(type =>
          [...(ld[type] ?? [])].sort(compareRowOrder).map(item => ({ type, item })));
        return { level, vulnsA: ld.total_vulns_a ?? 0, vulnsB: ld.total_vulns_b ?? 0, rows };
      }).filter(level => level.rows.length || level.vulnsA !== level.vulnsB);
    }

    // Rows per change type for the whole comparison.
    export function compareCounts(levels) {
      const counts = { all: 0, added: 0, removed: 0, changed: 0 };
      for (const level of levels) {
        for (const row of level.rows) { counts[row.type]++; counts.all++; }
      }
      return counts;
    }

    // The levels shown for a filter, with only their matching rows. Under "all"
    // a level whose only change is its vulnerability count stays as a level row;
    // under a type filter a level without a matching row is left out.
    export function compareVisibleLevels(levels, filter) {
      if (filter === "all") return levels;
      return levels.map(level => ({ ...level, rows: level.rows.filter(row => row.type === filter) }))
        .filter(level => level.rows.length);
    }

    // The text of one side of a score column; null when the side does not exist.
    // A side without findings has no score ("—"); with findings but no value the
    // service sent no aggregate: CVSS "no data", EPSS/LEV "no complete data".
    export function compareScore(kind, item, side) {
      const vulns = item[`vulns_${side}`] ?? 0;
      if (vulns <= 0) return { text: "—", missing: true };
      const raw = item[`max_${kind}_${side}`];
      const value = kind === "cvss" ? formatCvss(raw) : formatPercent(raw);
      if (value == null) return { text: t(kind === "cvss" ? "noData" : "diffIncomplete"), missing: true, words: true };
      return { text: value, missing: false };
    }

    // The side a row describes: the new one, except for removed rows.
    const currentSide = type => (type === "removed" ? "a" : "b");

    function scoreHtml({ text, missing, words }) {
      const cls = [missing ? "diff-value-missing" : "", words ? "diff-value-words" : ""].filter(Boolean).join(" ");
      return cls ? `<span class="${cls}">${esc(text)}</span>` : esc(text);
    }

    // One value, or "a → b" on a changed row whose sides differ.
    function sidesHtml(type, a, b) {
      if (type !== "changed" || a.text === b.text) return `<span class="diff-sides">${scoreHtml(type === "removed" ? a : b)}</span>`;
      return `<span class="diff-sides">${scoreHtml(a)} → ${scoreHtml(b)}</span>`;
    }

    function countHtml(type, item) {
      const a = item.vulns_a ?? 0, b = item.vulns_b ?? 0;
      const one = n => esc(n);
      if (type === "added") return one(b);
      if (type === "removed" || a === b) return one(type === "removed" ? a : b);
      return `<span class="diff-sides">${one(a)} → ${one(b)}</span>`;
    }

    function markersHtml(type, item) {
      const side = currentSide(type);
      const markers = [];
      if ((item[`vulns_${side}`] ?? 0) > 0) markers.push(["direct", "topologyVulnerableComponent"]);
      if (item.has_vuln_dep) markers.push(["dependency", "topologyVulnerableDependency"]);
      return markers.map(([kind, key]) => `<span class="diff-marker diff-marker-${kind}">${t(key)}</span>`).join("");
    }

    function versionButton(version, sbom, key, name) {
      const label = version || t("noData");
      return `<button type="button" class="diff-version${version ? "" : " diff-value-missing"}" aria-haspopup="dialog"
               aria-label="${esc(t("diffVersionDetails", label, name, sbom))}"
               data-action="show-component" data-sbom="${esc(sbom)}" data-component="${esc(key)}">${esc(label)}</button>`;
    }

    function versionsHtml(type, item, sbomA, sbomB) {
      const a = () => versionButton(item.version_a, sbomA, item.name, item.name);
      const b = () => versionButton(item.version_b, sbomB, item.key_b ?? item.name, item.name);
      if (type === "added") return b();
      if (type === "removed") return a();
      return `${a()}<span class="diff-arrow" aria-hidden="true">→</span>${b()}`;
    }

    function cvssHtml(type, item) {
      const a = compareScore("cvss", item, "a");
      const b = compareScore("cvss", item, "b");
      let marker = "";
      if (type !== "removed" && !b.missing) {
        const severity = _severityFromCvss(b.text);
        marker = `<span class="${_severityClass(severity)}">${t("severity" + severity)}</span>`;
      }
      return `<span class="diff-cvss">${sidesHtml(type, a, b)}${marker}</span>`;
    }

    function rowHtml({ type, item }, sbomA, sbomB) {
      const score = kind => sidesHtml(type, compareScore(kind, item, "a"), compareScore(kind, item, "b"));
      return `<tr class="diff-row diff-row-${type}">
          <td class="diff-change"><span aria-hidden="true">${COMPARE_SIGNS[type]}</span> ${t(COMPARE_LABELS[type])}</td>
          <td class="diff-component"><span class="diff-name">${esc(item.name)}</span>${markersHtml(type, item)}</td>
          <td class="diff-versions">${versionsHtml(type, item, sbomA, sbomB)}</td>
          <td class="diff-number">${countHtml(type, item)}</td>
          <td class="diff-number">${cvssHtml(type, item)}</td>
          <td class="diff-probability">${score("epss")}</td>
          <td class="diff-probability">${score("lev")}</td>
        </tr>`;
    }

    const CHECK_ICON = `<svg aria-hidden="true" focusable="false" class="diff-pill-check" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5 5.75 10.25 11 4.5" /></svg>`;

    export const DiffTable = {
      // Filter pills and the summary line, for the whole comparison.
      toolbar(counts, filter) {
        const pill = (value, key) => `
            <label class="diff-pill">
              <input type="radio" name="diff-filter" value="${value}" class="site-visually-hidden"${filter === value ? " checked" : ""} />
              ${CHECK_ICON}${value === "all" ? "" : `<span aria-hidden="true">${COMPARE_SIGNS[value]}</span>`}<span>${t(key, counts[value])}</span>
            </label>`;
        return `<div class="diff-toolbar">
            <fieldset class="diff-filter">
              <legend class="site-visually-hidden">${t("diffFilterLegend")}</legend>
              ${pill("all", "diffFilterAll")}${pill("added", "diffFilterAdded")}${pill("removed", "diffFilterRemoved")}${pill("changed", "diffFilterChanged")}
            </fieldset>
            <p class="diff-summary">${t("diffSummary", counts.added, counts.removed, counts.changed)}</p>
          </div>`;
      },

      // The table of the visible levels; empty string when no row matches.
      table(levels, sbomA, sbomB) {
        if (!levels.length) return "";
        const heads = ["diffColChange", "diffComponent", "diffColVersion", "diffColVulns", "diffColCvss", "diffColEpss", "diffColLev"];
        const body = levels.map(level => `
            <tbody>
              <tr class="diff-level-row">
                <th scope="rowgroup" colspan="7">
                  <span class="diff-level-inner">
                    <span class="diff-level-title">${esc(t("diffLevelTitle", level.level))}</span>
                    <span class="diff-level-vulns">${esc(t("diffLevelVulns", level.vulnsA, level.vulnsB))}</span>
                  </span>
                </th>
              </tr>
              ${level.rows.map(row => rowHtml(row, sbomA, sbomB)).join("")}
            </tbody>`).join("");
        return `<div class="diff-scroll" role="region" aria-labelledby="diff-caption" tabindex="0">
            <table class="diff-table">
              <caption id="diff-caption" class="site-visually-hidden">${esc(t("diffTableCaption", sbomA, sbomB))}</caption>
              <colgroup>
                <col class="diff-col-change" /><col class="diff-col-component" /><col class="diff-col-version" /><col class="diff-col-vulns" />
                <col class="diff-col-cvss" /><col class="diff-col-epss" /><col class="diff-col-lev" />
              </colgroup>
              <thead><tr>${heads.map(key => `<th scope="col">${t(key)}</th>`).join("")}</tr></thead>
              ${body}
            </table>
          </div>`;
      },
    };
