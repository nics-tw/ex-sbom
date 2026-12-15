// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { localizeText, isComposingKey } from "../../shared/dom.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // TOPOLOGY FILTER — the bar above the topology list of a version tab: all
    // components or only vulnerable ones, one level, and a name filter. The three
    // combine (AND). Filtering runs on the topology already loaded.
    // ═══════════════════════════════════════════════════════════════════════════

    export function defaultFilter() {
      return { scope: "all", level: "all", name: "" };
    }

    // Levels in order, each with the set of rows that count as vulnerable (a known
    // vulnerability or a vulnerable dependency: the rows that carry a marker) and
    // the lower-case names the name filter compares with.
    export function prepareLevels(data) {
      return [...data].sort((a, b) => a.level - b.level).map(level => ({
        ...level,
        vulnerable: new Set([...(level.components_with_vuln ?? []), ...(level.components_with_vuln_dep ?? [])]),
        keys: level.components.map(component => component.toLowerCase()),
      }));
    }

    // Rows of the whole version, as the groups count them (a component per level).
    export function filterCounts(levels) {
      let all = 0;
      let vulnerable = 0;
      for (const level of levels) {
        all += level.components.length;
        for (const component of level.components) if (level.vulnerable.has(component)) vulnerable++;
      }
      return { all, vulnerable };
    }

    // True when the switch or the name narrows the rows (the level only picks a group).
    export function isFiltering(filter) {
      return filter.scope === "vulnerable" || filter.name.trim() !== "";
    }

    export function levelShown(level, filter) {
      return filter.level === "all" || String(level.level) === filter.level;
    }

    // The level's rows that pass the switch and the name (case-insensitive part
    // of the component name, spaces around it ignored), in their order.
    export function matchingComponents(level, filter) {
      const query = filter.name.trim().toLowerCase();
      const onlyVulnerable = filter.scope === "vulnerable";
      if (!query && !onlyVulnerable) return level.components;
      return level.components.filter((component, i) =>
        (!onlyVulnerable || level.vulnerable.has(component)) && (!query || level.keys[i].includes(query)));
    }

    // The filter bar; onChange receives the changed part of the filter.
    export function buildFilterBar(levels, filter, onChange) {
      const counts = filterCounts(levels);
      const bar = document.createElement("div");
      bar.className = "topology-filter";
      const check = `<svg aria-hidden="true" focusable="false" class="topology-scope-check" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M3 7.5 5.75 10.25 11 4.5" /></svg>`;
      const scopeOption = (value, key, count) => `
          <label class="topology-scope-option">
            <input type="radio" name="topology-scope" value="${value}" class="site-visually-hidden"${filter.scope === value ? " checked" : ""} />
            ${check}<span data-i18n="${key}" data-i18n-args="[${count}]">${t(key, count)}</span>
          </label>`;
      const levelOption = level => level.level === 0
        ? `<option value="0" data-i18n="topologyLevelRoot">${t("topologyLevelRoot")}</option>`
        : `<option value="${level.level}" data-i18n="topologyLevelNumber" data-i18n-args="[${level.level}]">${t("topologyLevelNumber", level.level)}</option>`;
      bar.innerHTML = `
        <div class="topology-filter-controls">
          <fieldset class="topology-scope">
            <legend class="site-visually-hidden" data-i18n="topologyScope">${t("topologyScope")}</legend>
            ${scopeOption("all", "topologyScopeAll", counts.all)}
            ${scopeOption("vulnerable", "topologyScopeVulnerable", counts.vulnerable)}
          </fieldset>
          <label for="topology-level" class="site-visually-hidden" data-i18n="topologyLevel">${t("topologyLevel")}</label>
          <select id="topology-level" class="control-field topology-level-select">
            <option value="all" data-i18n="topologyLevelAll">${t("topologyLevelAll")}</option>
            ${levels.map(levelOption).join("")}
          </select>
        </div>
        <div class="topology-filter-field">
          <label for="topology-filter-name" class="topology-filter-label" data-i18n="topologyFilterLabel">${t("topologyFilterLabel")}</label>
          <input id="topology-filter-name" type="text" class="control-field topology-filter-input" autocomplete="off" spellcheck="false"
                 data-i18n-placeholder="topologyFilterPlaceholder" placeholder="${t("topologyFilterPlaceholder")}" />
        </div>`;

      const select = bar.querySelector("#topology-level");
      select.value = filter.level;
      const input = bar.querySelector("#topology-filter-name");
      input.value = filter.name;
      for (const radio of bar.querySelectorAll(".topology-scope input")) {
        radio.addEventListener("change", () => { if (radio.checked) onChange({ scope: radio.value }); });
      }
      select.addEventListener("change", () => onChange({ level: select.value }));
      input.addEventListener("input", () => onChange({ name: input.value }));
      // Esc empties the name filter; focus stays in the field.
      input.addEventListener("keydown", event => {
        if (isComposingKey(event) || event.key !== "Escape" || !input.value) return;
        event.preventDefault();
        event.stopPropagation();
        input.value = "";
        onChange({ name: "" });
      });
      return bar;
    }

    // The message when no group is left; empty (and silent) otherwise.
    export function showNoMatch(status, noMatch) {
      if (noMatch) {
        status.className = "topology-filter-status status-msg status-msg-info";
        localizeText(status, "topologyNoMatch");
      } else {
        status.className = "topology-filter-status";
        delete status.dataset.i18n;
        status.textContent = "";
      }
    }
