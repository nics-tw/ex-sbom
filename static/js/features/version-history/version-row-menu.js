// SPDX-License-Identifier: MIT

import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { MenuButton } from "../../shared/menu.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // VERSION ROW MENU — the 「⋯」 button of a version history row and its menu:
    // 下載 PDF 報告, 重新命名, then 刪除 below a separator. Text only, no icons.
    // Opening, closing and the keyboard are MenuButton's; the menu's end edge
    // lines up with the button's, 4px below it.
    // ═══════════════════════════════════════════════════════════════════════════

    const MORE_ICON = '<svg aria-hidden="true" focusable="false" class="history-more-icon" viewBox="0 0 16 16" fill="currentColor"><circle cx="4" cy="8" r="1.2" /><circle cx="8" cy="8" r="1.2" /><circle cx="12" cy="8" r="1.2" /></svg>';

    // The 「⋯」 button and its (empty, hidden) menu for row `index` of the page.
    export function versionRowMenuButtonHtml(version, index) {
      const button = `version-menu-btn-${index}`;
      const menu = `version-menu-${index}`;
      return `<button type="button" id="${button}" class="control-secondary history-more version-menu-btn" aria-label="${esc(t("historyMoreActions", version))}" aria-controls="${menu}" data-menu="${menu}" data-version="${esc(version)}">${MORE_ICON}</button>
                <div id="${menu}" class="menu history-menu" role="menu" aria-labelledby="${button}" hidden></div>`;
    }

    function menuItem(action, text, { danger = false, disabled = false } = {}) {
      const attrs = [`type="button"`, `role="menuitem"`, `tabindex="-1"`, `data-action="${action}"`,
        `class="menu-item${danger ? " menu-item-danger" : ""}"`];
      if (disabled) attrs.push(`aria-disabled="true"`);
      return `<button ${attrs.join(" ")}><span class="menu-item-text">${esc(text)}</span></button>`;
    }

    // Markup of the menu. downloadBusy: a report is being prepared, so another
    // download cannot start yet.
    export function versionRowMenuHtml({ downloadBusy = false } = {}) {
      return [
        menuItem("download", t("downloadReport"), { disabled: downloadBusy }),
        menuItem("rename", t("historyRename")),
        `<div role="separator" class="menu-separator"></div>`,
        menuItem("delete", t("historyDelete"), { danger: true }),
      ].join("");
    }

    // Attaches a menu to every 「⋯」 button in `container`. state() is asked when
    // a menu opens; onChoose(action, button) runs after it closed. Returns the
    // menus, so the caller can close an open one before drawing the rows again.
    export function bindVersionRowMenus(container, { state, onChoose }) {
      return Array.from(container.querySelectorAll(".version-menu-btn")).map(button => {
        const menu = document.getElementById(button.dataset.menu);
        if (!menu) return null;
        return new MenuButton(button, menu, {
          align: "end",
          gap: 4,
          onOpen: () => { menu.innerHTML = versionRowMenuHtml(state()); },
          onChoose: item => onChoose(item.dataset.action, button),
        });
      }).filter(Boolean);
    }
