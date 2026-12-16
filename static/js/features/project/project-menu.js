// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { MenuButton } from "../../shared/menu.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // PROJECT MENU — content of the menu behind the project switcher: the project
    // list (the selected one checked), 「新增專案」, then the current project's
    // rename and delete. Opening, closing and the keyboard are MenuButton's.
    // ═══════════════════════════════════════════════════════════════════════════

    const PROJECT_MENU_ICONS = {
      check: '<path d="M3 7.25l2.75 2.75L11 4.25" stroke-width="1.75" />',
      plus: '<path d="M7 2.75v8.5M2.75 7h8.5" stroke-width="1.75" />',
      pencil: '<path d="M9.25 2.75l2 2L5 11H3V9l6.25-6.25z" stroke-width="1.5" />',
      trash: '<path d="M2.75 4h8.5M5.5 4V2.75h3V4M3.75 4l.5 7.25h5.5l.5-7.25M6 6v3.5M8 6v3.5" stroke-width="1.5" />',
    };

    function projectMenuIcon(name) {
      const shape = name ? PROJECT_MENU_ICONS[name] : "";
      return `<svg aria-hidden="true" focusable="false" class="menu-item-icon" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-linecap="round" stroke-linejoin="round">${shape}</svg>`;
    }

    function projectMenuItem({ role = "menuitem", action, text, icon = "", checked, id, danger = false }) {
      const attrs = [`type="button"`, `role="${role}"`, `tabindex="-1"`, `data-action="${action}"`,
        `class="menu-item${danger ? " menu-item-danger" : ""}"`];
      if (role === "menuitemradio") attrs.push(`aria-checked="${checked ? "true" : "false"}"`);
      if (id !== undefined) attrs.push(`data-project-id="${esc(id)}"`, `title="${esc(text)}"`);
      return `<button ${attrs.join(" ")}>${projectMenuIcon(icon)}<span class="menu-item-text">${esc(text)}</span></button>`;
    }

    // Markup of the menu. projects: [{ ID, Name }] in the list's order; checkedID:
    // the selected project; current: { name } of the loaded project, or null when
    // none is loaded (then rename and delete are left out).
    export function projectMenuHtml(projects, checkedID, current) {
      const parts = [];
      if (projects.length) {
        parts.push(`<div role="group" class="menu-group" aria-labelledby="project-menu-list-label">
          <div id="project-menu-list-label" class="menu-label">${esc(t("projectListLabel"))}</div>
          ${projects.map(project => {
            const checked = String(project.ID) === String(checkedID);
            return projectMenuItem({ role: "menuitemradio", action: "select", text: project.Name,
              icon: checked ? "check" : "", checked, id: project.ID });
          }).join("")}
        </div>
        <div role="separator" class="menu-separator"></div>`);
      }
      parts.push(projectMenuItem({ action: "create", text: t("projectNew"), icon: "plus" }));
      if (current) {
        const label = t("projectCurrentLabel", current.name);
        parts.push(`<div role="separator" class="menu-separator"></div>
        <div role="group" class="menu-group" aria-labelledby="project-menu-current-label">
          <div id="project-menu-current-label" class="menu-label" title="${esc(label)}">${esc(label)}</div>
          ${projectMenuItem({ action: "rename", text: t("projectRenameTitle"), icon: "pencil" })}
          ${projectMenuItem({ action: "delete", text: t("projectDeleteTitle"), icon: "trash", danger: true })}
        </div>`);
      }
      return parts.join("");
    }

    export const ProjectMenu = {
      _menu: null,

      // state() returns { projects, checkedID, current } at the moment the menu opens.
      // placement() gives the menu's position options for the switcher's current
      // place (below it in the sidebar column, beside it in the rail).
      bind({ state, onSelect, onCreate, onRename, onDelete, placement = null }) {
        const button = document.getElementById("project-menu-btn");
        const menu = document.getElementById("project-menu");
        if (!button || !menu) return;
        this._menu = new MenuButton(button, menu, {
          // The menu's edge sits 2px left of the switcher's, as designed.
          offset: -2,
          placement,
          onOpen: () => {
            const { projects, checkedID, current } = state();
            menu.innerHTML = projectMenuHtml(projects, checkedID, current);
          },
          onChoose: item => {
            const action = item.dataset.action;
            if (action === "select") onSelect(item.dataset.projectId);
            else if (action === "create") onCreate();
            else if (action === "rename") onRename();
            else if (action === "delete") onDelete();
          },
        });
      },

      // The project list changed: an open menu shows the new list.
      refresh() {
        this._menu?.refresh();
      },

      close() {
        this._menu?.close({ returnFocus: false });
      },
    };
