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
    const SEVERITY_LEVELS = ["Critical", "High", "Medium", "Low", "None", "Unknown"];
    const SIDE_FLAGS = ["has_vuln_a", "has_vuln_b", "has_vuln_dep_a", "has_vuln_dep_b"];
    // Words of the change reasons; "version" has none (the version column shows it).
    const REASON_KEYS = {
      vuln_count: "diffReasonVulnCount",
      level: "diffReasonLevel",
      vuln_dep: "diffReasonVulnDep",
      installed_version: "diffReasonInstalledVersion",
      vuln_risk: "diffReasonVulnRisk",
    };

    // The side a row describes: the new one, except for removed rows.
    const currentSide = type => (type === "removed" ? "a" : "b");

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

    // The whole-SBOM figures of a comparison (all levels):
    // { total: [a, b], severities: [[level, a, b], …] | null }; null when the
    // service sent no totals (older data), and the view shows no summary.
    export function compareWholeSummary(data) {
      if (typeof data?.total_vulns_a !== "number" || typeof data?.total_vulns_b !== "number") return null;
      const sides = [data.severity_counts_a, data.severity_counts_b];
      const count = (counts, level) => {
        const value = Number(counts[level.toLowerCase()]);
        return Number.isFinite(value) && value > 0 ? value : 0;
      };
      return {
        total: [data.total_vulns_a, data.total_vulns_b],
        severities: sides.every(counts => counts && typeof counts === "object")
          ? SEVERITY_LEVELS.map(level => [level, count(sides[0], level), count(sides[1], level)])
          : null,
      };
    }

    // Whether a response comes from a service that describes each side
    // (has_vuln_a/_b, has_vuln_dep_a/_b). Those flags are left out when false,
    // so a single row cannot tell: the same service always sends the whole-SBOM
    // severity counts, and any row that carries one of the flags also counts.
    export function compareHasSideFlags(data) {
      if (data?.severity_counts_a || data?.severity_counts_b) return true;
      return Object.values(data?.by_level ?? {}).some(level =>
        COMPARE_TYPES.some(type => (level?.[type] ?? []).some(item =>
          SIDE_FLAGS.some(flag => Object.hasOwn(item ?? {}, flag)))));
    }

    // The markers under a component's name ("direct", "dependency"). With the
    // per-side flags they describe side B only, so a removed row has none.
    // Without them (older data) as before: a known vulnerability from the shown
    // side's findings, a vulnerable dependency from the shared flag.
    export function compareMarkers(type, item, sideFlags) {
      const markers = [];
      if (sideFlags) {
        if (type === "removed") return markers;
        if (item.has_vuln_b) markers.push("direct");
        if (item.has_vuln_dep_b) markers.push("dependency");
        return markers;
      }
      if ((item[`vulns_${currentSide(type)}`] ?? 0) > 0) markers.push("direct");
      if (item.has_vuln_dep) markers.push("dependency");
      return markers;
    }

    // Why a changed row whose version did not change is listed, in the
    // service's order; null when the reasons include the version or are absent.
    export function compareReasons(type, item) {
      const reasons = Array.isArray(item.change_reasons) ? item.change_reasons : [];
      if (type !== "changed" || !reasons.length || reasons.includes("version")) return null;
      const words = reasons.filter(reason => Object.hasOwn(REASON_KEYS, reason)).map(reason => t(REASON_KEYS[reason]));
      return words.length ? t("diffChangeReasons", words.join(t("diffReasonSeparator"))) : null;
    }

    // The version a side shows: the one actually used when the declared one is a
    // placeholder (effective_version_*), else the declared one.
    const usedVersion = (item, side) => item[`effective_version_${side}`] || item[`version_${side}`];
    const placeholder = (item, side) => {
      const used = item[`effective_version_${side}`];
      return Boolean(used) && used !== item[`version_${side}`];
    };

    // The notes under the versions for sides that show the version actually
    // used: "declared as …"; on a changed row the side is named, unless both
    // sides declared the same placeholder.
    export function compareDeclaredNotes(type, item) {
      const sides = type === "added" ? ["b"] : type === "removed" ? ["a"] : ["a", "b"];
      const declared = sides.filter(side => placeholder(item, side));
      if (!declared.length) return [];
      const version = side => item[`version_${side}`] ?? "";
      if (sides.length === 1 || (declared.length === 2 && version("a") === version("b"))) return [t("declaredVersion", version(declared[0]))];
      return declared.map(side => t("declaredVersionSide", side.toUpperCase(), version(side)));
    }

    // The text of one side of a score column. A side without findings has no
    // score ("—", empty); with findings but no value: CVSS "no data"; EPSS/LEV
    // "undetermined" when the service withheld a maximum that only has a lower
    // bound (max_*_partial_*), else "no data".
    export function compareScore(kind, item, side) {
      const vulns = item[`vulns_${side}`] ?? 0;
      if (vulns <= 0) return { text: "—", missing: true, empty: true };
      const raw = item[`max_${kind}_${side}`];
      const value = kind === "cvss" ? formatCvss(raw) : formatPercent(raw);
      if (value != null) return { text: value, missing: false };
      const partial = kind !== "cvss" && item[`max_${kind}_partial_${side}`] === true;
      return { text: t(partial ? "diffUndetermined" : "noData"), missing: true, words: true };
    }

    // What a score cell shows: { values: [one] | [a, b] }. Added and removed
    // rows show their one side; a changed row shows "a → b", or the value once
    // when both sides read the same. A side without findings reads "—", so a
    // component that lost its findings shows "9.8 → —" and not a bare "9.8".
    export function compareScoreCell(kind, type, item) {
      if (type === "added") return { values: [compareScore(kind, item, "b")] };
      if (type === "removed") return { values: [compareScore(kind, item, "a")] };
      const a = compareScore(kind, item, "a");
      const b = compareScore(kind, item, "b");
      return a.text === b.text ? { values: [b] } : { values: [a, b] };
    }

    function scoreHtml({ text, missing, words }) {
      const cls = [missing ? "diff-value-missing" : "", words ? "diff-value-words" : ""].filter(Boolean).join(" ");
      return cls ? `<span class="${cls}">${esc(text)}</span>` : esc(text);
    }

    function sidesHtml({ values }) {
      return `<span class="diff-sides">${values.map(scoreHtml).join(" → ")}</span>`;
    }

    function countHtml(type, item) {
      const a = item.vulns_a ?? 0, b = item.vulns_b ?? 0;
      const one = n => esc(n);
      if (type === "added") return one(b);
      if (type === "removed" || a === b) return one(type === "removed" ? a : b);
      return `<span class="diff-sides">${one(a)} → ${one(b)}</span>`;
    }

    const MARKER_KEYS = { direct: "topologyVulnerableComponent", dependency: "topologyVulnerableDependency" };

    function markersHtml(type, item, sideFlags) {
      return compareMarkers(type, item, sideFlags)
        .map(kind => `<span class="diff-marker diff-marker-${kind}">${t(MARKER_KEYS[kind])}</span>`).join("");
    }

    function reasonsHtml(type, item) {
      const reasons = compareReasons(type, item);
      return reasons ? `<span class="diff-reasons">${esc(reasons)}</span>` : "";
    }

    function versionButton(version, sbom, key, name) {
      const label = version || t("noData");
      return `<button type="button" class="diff-version${version ? "" : " diff-value-missing"}" aria-haspopup="dialog"
               aria-label="${esc(t("diffVersionDetails", label, name, sbom))}"
               data-action="show-component" data-sbom="${esc(sbom)}" data-component="${esc(key)}">${esc(label)}</button>`;
    }

    function versionsHtml(type, item, sbomA, sbomB) {
      const a = () => versionButton(usedVersion(item, "a"), sbomA, item.name, item.name);
      const b = () => versionButton(usedVersion(item, "b"), sbomB, item.key_b ?? item.name, item.name);
      const notes = compareDeclaredNotes(type, item).map(note => `<span class="diff-declared">${esc(note)}</span>`).join("");
      if (type === "added") return b() + notes;
      if (type === "removed") return a() + notes;
      return `${a()}<span class="diff-arrow" aria-hidden="true">→</span>${b()}${notes}`;
    }

    function cvssHtml(type, item) {
      const b = compareScore("cvss", item, "b");
      let marker = "";
      if (type !== "removed" && !b.missing) {
        const severity = _severityFromCvss(b.text);
        marker = `<span class="${_severityClass(severity)}">${t("severity" + severity)}</span>`;
      }
      return `<span class="diff-cvss">${sidesHtml(compareScoreCell("cvss", type, item))}${marker}</span>`;
    }

    function rowHtml({ type, item }, sbomA, sbomB, sideFlags) {
      const score = kind => sidesHtml(compareScoreCell(kind, type, item));
      return `<tr class="diff-row diff-row-${type}">
          <td class="diff-change"><span aria-hidden="true">${COMPARE_SIGNS[type]}</span> ${t(COMPARE_LABELS[type])}</td>
          <td class="diff-component"><span class="diff-name">${esc(item.name)}</span>${markersHtml(type, item, sideFlags)}${reasonsHtml(type, item)}</td>
          <td class="diff-versions">${versionsHtml(type, item, sbomA, sbomB)}</td>
          <td class="diff-number">${countHtml(type, item)}</td>
          <td class="diff-number">${cvssHtml(type, item)}</td>
          <td class="diff-probability">${score("epss")}</td>
          <td class="diff-probability">${score("lev")}</td>
        </tr>`;
    }

    const CHECK_ICON = `<svg aria-hidden="true" focusable="false" class="diff-pill-check" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5 5.75 10.25 11 4.5" /></svg>`;

    // The whole-SBOM summary of the conditions card (compareWholeSummary).
    function wholeHtml(whole) {
      if (!whole) return "";
      const levels = whole.severities ? `
            <ul class="diff-whole-levels" role="list">${whole.severities.map(([level, a, b]) => `
              <li class="diff-whole-level"><span class="${_severityClass(level)}">${t("severity" + level)}</span> <span class="diff-whole-count">${esc(t("diffSeverityChange", a, b))}</span></li>`).join("")}
            </ul>` : "";
      return `<div class="diff-whole">
            <p class="diff-whole-total"><span class="diff-whole-label">${t("diffWholeSbom")}</span> <span>${esc(t("diffTotalVulns", ...whole.total))}</span></p>${levels}
          </div>`;
    }

    export const DiffTable = {
      // The whole-SBOM summary alone, for a comparison without changed rows.
      whole(whole) {
        return wholeHtml(whole);
      },

      // The whole-SBOM summary (when the service sent it), the filter pills and
      // the summary line, for the whole comparison.
      toolbar(counts, filter, whole = null) {
        const pill = (value, key) => `
            <label class="diff-pill">
              <input type="radio" name="diff-filter" value="${value}" class="site-visually-hidden"${filter === value ? " checked" : ""} />
              ${CHECK_ICON}${value === "all" ? "" : `<span aria-hidden="true">${COMPARE_SIGNS[value]}</span>`}<span>${t(key, counts[value])}</span>
            </label>`;
        return `${wholeHtml(whole)}<div class="diff-toolbar">
            <fieldset class="diff-filter">
              <legend class="site-visually-hidden">${t("diffFilterLegend")}</legend>
              ${pill("all", "diffFilterAll")}${pill("added", "diffFilterAdded")}${pill("removed", "diffFilterRemoved")}${pill("changed", "diffFilterChanged")}
            </fieldset>
            <p class="diff-summary">${t("diffSummary", counts.added, counts.removed, counts.changed)}</p>
          </div>`;
      },

      // The table of the visible levels; empty string when no row matches.
      // sideFlags: the response describes each side (compareHasSideFlags).
      table(levels, sbomA, sbomB, { sideFlags = false } = {}) {
        if (!levels.length) return "";
        const heads = ["diffColChange", "diffComponent", "diffColVersion", "diffColVulns", "diffColCvss", "diffColEpss", "diffColLev"];
        const body = levels.map(level => `
            <tbody>
              <tr class="diff-level-row">
                <th scope="rowgroup" colspan="7">
                  <span class="diff-level-inner">
                    <span class="diff-level-title">${esc(level.level === 0 ? t("rootLevel") : t("level", level.level))}</span>
                    <span class="diff-level-vulns">${esc(t("diffLevelVulns", level.vulnsA, level.vulnsB))}</span>
                  </span>
                </th>
              </tr>
              ${level.rows.map(row => rowHtml(row, sbomA, sbomB, sideFlags)).join("")}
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
