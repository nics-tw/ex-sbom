// SPDX-License-Identifier: MIT

import { localizeText } from "../../shared/dom.js";
import { levelShown, matchingComponents } from "./topology-filter.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // TOPOLOGY LIST — one group per level: a header that folds the group and a
    // body with the rows that pass the filter, ten at first, then 「顯示所有 N 個
    // 元件」. The header (and so whether the group is folded) stays when the
    // filter changes; only the rows are built again.
    // ═══════════════════════════════════════════════════════════════════════════
    const FIRST_ROWS = 10;

    // Partly unqueried levels keep 「沒有漏洞」 on purpose: the rows carry the mark.
    export function levelBadge(level) {
      if (level.total_vulns > 0) return ["vulnerabilities", level.total_vulns];
      const unqueried = new Set(level.components_unqueried ?? []);
      const components = level.components ?? [];
      if (components.length > 0 && components.every(component => unqueried.has(component))) return ["queryNotQueried"];
      return ["noVulnerabilities"];
    }

    // row: { open(component, button, level), isSelected(level, component), built(button) }
    export function buildLevelPanel(level, row) {
      const panel = document.createElement("div");
      panel.className = "topology-group";

      const header = document.createElement("button");
      header.type = "button";
      header.className = "topology-group-header";
      header.setAttribute("aria-expanded", "true");
      header.setAttribute("aria-controls", `topology-level-${level.level}`);

      const titleEl = document.createElement("span");
      titleEl.className = "topology-group-title";
      titleEl.id = `topology-level-title-${level.level}`;
      const levelName = document.createElement("span");
      levelName.className = "topology-group-name";
      const description = document.createElement("span");
      description.className = "topology-group-desc";
      if (level.level === 0) {
        description.classList.add("topology-group-desc-root");
        localizeText(levelName, "rootLevel");
        localizeText(description, "topLevelDependencies");
      } else {
        localizeText(levelName, "level", level.level);
        localizeText(description, "componentsCount", level.components.length);
      }
      // A space before 「(…)」 in English; none before the full-width 「（…）」.
      const gap = document.createElement("span");
      localizeText(gap, "titleGap");
      titleEl.append(levelName, gap, description);

      const right = document.createElement("span");
      right.className = "topology-group-count";
      const badge = document.createElement("span");
      localizeText(badge, ...levelBadge(level));

      const foldIcon = document.createElement("span");
      foldIcon.className = "topology-chevron";
      foldIcon.setAttribute("aria-hidden", "true");
      foldIcon.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" focusable="false" viewBox="0 0 12 12" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
          <path d="M4.5 2.5L8 6l-3.5 3.5" />
        </svg>`;

      right.appendChild(badge);
      header.appendChild(foldIcon);
      header.appendChild(titleEl);
      header.appendChild(right);
      panel.appendChild(header);

      const list = document.createElement("div");
      list.id = `topology-level-${level.level}`;
      list.className = "topology-group-body";
      header.addEventListener("click", () => {
        list.hidden = !list.hidden;
        header.setAttribute("aria-expanded", String(!list.hidden));
      });
      panel.appendChild(list);

      let matches = level.components;
      let showingAll = false;

      const renderBody = () => {
        list.replaceChildren();
        if (level.components.length === 0) {
          const msg = document.createElement("div");
          msg.className = "status-msg status-msg-info topology-message";
          localizeText(msg, "noComponents");
          list.appendChild(msg);
          return;
        }
        list.appendChild(buildRows(level, matches.slice(0, FIRST_ROWS), row));
        if (matches.length <= FIRST_ROWS) return;

        const additional = document.createElement("div");
        additional.id = `topology-level-more-${level.level}`;
        additional.className = "topology-more-list";

        const more = document.createElement("button");
        more.type = "button";
        more.className = "topology-more";
        more.id = `topology-level-toggle-${level.level}`;
        more.setAttribute("aria-controls", additional.id);
        more.setAttribute("aria-labelledby", `${more.id} ${titleEl.id}`);
        const updateMore = expanded => {
          showingAll = expanded;
          if (expanded) additional.replaceChildren(buildRows(level, matches.slice(FIRST_ROWS), row));
          else additional.replaceChildren();
          additional.hidden = !expanded;
          more.setAttribute("aria-expanded", String(expanded));
          if (expanded) localizeText(more, "showLess");
          else localizeText(more, "showAll", matches.length);
        };
        updateMore(showingAll);
        more.addEventListener("click", () => {
          const expand = additional.hidden;
          updateMore(expand);
          if (expand) {
            // The toggle now sits below the revealed rows, so move focus
            // to the first of them instead of leaving it past the list.
            additional.querySelector(".topology-row")?.focus();
          } else {
            // The toggle jumps up when the rows go away; keep it in view.
            more.scrollIntoView({ block: "nearest" });
          }
        });
        list.append(additional, more);
      };

      return {
        element: panel,
        // Shows the rows that pass the filter; a group outside the chosen level,
        // or without a matching row while rows are filtered, is hidden.
        // Returns whether the group is shown.
        refresh(filter, filtering) {
          const inLevel = levelShown(level, filter);
          matches = inLevel ? matchingComponents(level, filter) : [];
          panel.hidden = !inLevel || (filtering && matches.length === 0);
          if (!panel.hidden) renderBody();
          return !panel.hidden;
        },
      };
    }

    // The rows of a level; the import preview uses them too. A component in
    // level.components_unqueried (provided by both the preview and topology
    // API) carries the mark 「未查詢」, after 「相依元件具有漏洞」 when it has both.
    export function buildRows(level, components, row) {
      const list = document.createElement("ul");
      list.setAttribute("role", "list");
      list.className = "topology-list";
      const vulnerable = new Set(level.components_with_vuln ?? []);
      const vulnerableDependencies = new Set(level.components_with_vuln_dep ?? []);
      const unqueried = new Set(level.components_unqueried ?? []);

      for (const component of components) {
        const item = document.createElement("li");
        item.className = "topology-item";
        const button = document.createElement("button");
        button.type = "button";
        button.className = "topology-row";
        button.setAttribute("aria-haspopup", "dialog");
        button.textContent = component;
        if (vulnerable.has(component) || vulnerableDependencies.has(component)) {
          const direct = vulnerable.has(component);
          const status = document.createElement("span");
          status.className = direct ? "topology-status topology-status-direct" : "topology-status topology-status-dependency";
          localizeText(status, direct ? "topologyVulnerableComponent" : "topologyVulnerableDependency");
          button.appendChild(status);
        }
        if (unqueried.has(component)) {
          const mark = document.createElement("span");
          mark.className = "query-mark";
          localizeText(mark, "queryNotQueried");
          // With a marker before it, both stay together (see .topology-marks).
          const marker = button.querySelector(".topology-status");
          if (marker) {
            const marks = document.createElement("span");
            marks.className = "topology-marks";
            marks.append(marker, mark);
            button.appendChild(marks);
          } else {
            button.appendChild(mark);
          }
        }
        if (row.isSelected(level, component)) {
          button.setAttribute("aria-current", "true");
          row.built(button);
        }
        button.addEventListener("click", () => row.open(component, button, level));
        item.appendChild(button);
        list.appendChild(item);
      }
      return list;
    }
