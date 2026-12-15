// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";
import { t } from "../../shared/i18n.js";
import { esc } from "../../shared/dom.js";
import { MenuButton, closeOpenMenus } from "../../shared/menu.js";
import { Search } from "../search/search.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // SIDEBAR — one column in three presentations:
    // - expanded (240px, at 1100px and wider), rail (80px, from 640px) and, below
    //   640px, a top bar whose menu button opens the same content as a drawer;
    // - the button at the top left collapses the expanded column to the rail and
    //   expands the rail again; the choice lasts until the page is reloaded;
    // - in the rail the items show a short label and a tooltip with the full name
    //   on hover and keyboard focus, and the language switch becomes a menu;
    // - the drawer: the rest of the page is inert while it is open, Tab stays in
    //   it, Esc / the menu button / the scrim close it and focus returns to the
    //   menu button; choosing a view or switching the project closes it.
    // The presentation itself is CSS (media queries plus data-sidebar on
    // .app-shell), so the page does not move when the scripts load.
    // ═══════════════════════════════════════════════════════════════════════════

    const SIDEBAR_PHONE = "(max-width: 639px)";
    const SIDEBAR_WIDE = "(min-width: 1100px)";
    const SIDEBAR_FOCUSABLE = 'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

    // choice: "rail", "expanded" or null (the default for the width).
    export function sidebarPresentation({ phone, wide, choice }) {
      if (phone) return "drawer";
      if (choice === "rail" || choice === "expanded") return choice;
      return wide ? "expanded" : "rail";
    }

    // The i18n key naming what the top-left button does now.
    export function sidebarToggleLabel(presentation, drawerOpen) {
      if (presentation === "drawer") return drawerOpen ? "navClose" : "navOpen";
      return presentation === "rail" ? "sidebarExpand" : "sidebarCollapse";
    }

    // Menus of the rail open beside their item (A9-1024a, A9-1024d): the project
    // menu 4px below the item's top, the language menu ending 2px below the
    // item's bottom; both 8px right of the rail.
    export function sidebarMenuPlacement(kind, presentation) {
      if (presentation !== "rail") return {};
      return kind === "language"
        ? { side: "end", gap: 16, offset: 2, align: "end" }
        : { side: "end", gap: 16, offset: 4, align: "start" };
    }

    const SIDEBAR_CHECK = '<path d="M3 7.5l2.5 2.5L11 4.5" />';

    // The rail's language menu: both languages under their own names, the
    // current one checked (same structure as the project menu).
    export function languageMenuHtml(current) {
      return [["zh", "zh-Hant", "正體中文"], ["en", "en", "English"]].map(([code, lang, name]) => {
        const checked = code === current;
        return `<button type="button" role="menuitemradio" tabindex="-1" class="menu-item" lang="${lang}" data-language="${code}" aria-checked="${checked}">`
          + `<svg aria-hidden="true" focusable="false" class="menu-item-icon" viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">${checked ? SIDEBAR_CHECK : ""}</svg>`
          + `<span class="menu-item-text">${esc(name)}</span></button>`;
      }).join("");
    }

    const sidebarById = id => document.getElementById(id);

    export const Sidebar = {
      _choice: null,
      _drawerOpen: false,
      _projectID: null,
      _phone: null,
      _wide: null,
      _languageMenu: null,

      presentation() {
        return sidebarPresentation({ phone: Boolean(this._phone?.matches), wide: Boolean(this._wide?.matches), choice: this._choice });
      },

      menuPlacement(kind) {
        return sidebarMenuPlacement(kind, this.presentation());
      },

      bind() {
        const toggle = sidebarById("sidebar-toggle");
        if (!toggle) return;
        this._phone = globalThis.matchMedia?.(SIDEBAR_PHONE) ?? null;
        this._wide = globalThis.matchMedia?.(SIDEBAR_WIDE) ?? null;
        // A focused control that the new layout hides loses focus, before or
        // after the width change is reported; either way focus is not left on
        // the page itself.
        let hiddenLostFocus = false;
        document.addEventListener("focusout", event => {
          const target = event.target;
          hiddenLostFocus = !event.relatedTarget && Boolean(target?.getClientRects) && !target.getClientRects().length;
        });
        document.addEventListener("focusin", () => { hiddenLostFocus = false; });
        const onWidth = () => {
          // An open menu would hang where its button was; focus inside it, or on a
          // control the new layout hides, goes to the sidebar button.
          const focused = document.activeElement;
          const inMenu = Boolean(focused?.closest?.('[role="menu"]'));
          closeOpenMenus();
          if (this._drawerOpen && !this._phone?.matches) this.closeDrawer({ returnFocus: false });
          if (!this._phone?.matches) this._setSearchOpen(false, { focus: false });
          this.hideTooltip();
          this.translate();
          const onPage = !focused || focused === document.body;
          const hidden = !onPage && focused.getClientRects && !focused.getClientRects().length;
          if (inMenu || hidden || (onPage && hiddenLostFocus)) toggle.focus?.({ preventScroll: true });
          hiddenLostFocus = false;
        };
        this._phone?.addEventListener?.("change", onWidth);
        this._wide?.addEventListener?.("change", onWidth);

        toggle.addEventListener("click", () => this.toggle());
        sidebarById("sidebar-scrim")?.addEventListener("click", () => this.closeDrawer());
        sidebarById("search-toggle")?.addEventListener("click", () => this._setSearchOpen(!this._searchOpen()));
        sidebarById("app-sidebar")?.addEventListener("keydown", event => this._onDrawerKey(event));
        document.addEventListener("keydown", event => {
          if (event.key !== "Escape" || event.defaultPrevented) return;
          if (event.target?.closest?.("dialog")) return;
          if (sidebarById("rail-tooltip")?.hidden === false) this.hideTooltip();
          else if (this._drawerOpen) {
            event.preventDefault();
            this.closeDrawer();
          }
        });

        // Choosing a view closes the drawer (focus goes back to the menu button).
        for (const id of ["main-tab-analysis", "main-tab-diff", "tutorial-btn"]) {
          sidebarById(id)?.addEventListener("click", () => {
            if (this._drawerOpen) this.closeDrawer();
          });
        }

        this._bindTooltips();
        this._bindLanguageMenu();
        this.translate();
      },

      // Called after every state change: a project switch closes the drawer.
      onStateChange() {
        this._refreshTooltip();
        if (State.projectID !== this._projectID) {
          const switched = this._projectID !== null;
          this._projectID = State.projectID;
          if (switched && this._drawerOpen) this.closeDrawer();
        }
      },

      translate() {
        const toggle = sidebarById("sidebar-toggle");
        toggle?.setAttribute("aria-label", t(sidebarToggleLabel(this.presentation(), this._drawerOpen)));
        this._refreshTooltip();
      },

      toggle() {
        const presentation = this.presentation();
        if (presentation === "drawer") {
          if (this._drawerOpen) this.closeDrawer();
          else this.openDrawer();
          return;
        }
        this._choice = presentation === "rail" ? "expanded" : "rail";
        const shell = sidebarById("app-sidebar")?.parentElement;
        if (shell?.dataset) shell.dataset.sidebar = this._choice;
        this.hideTooltip();
        this.translate();
      },

      // Everything outside the sidebar becomes inert: main content, skip link
      // and the search button of the top bar.
      _inertTargets() {
        return [sidebarById("main-content"), document.querySelector?.(".site-skip"), sidebarById("search-toggle")].filter(Boolean);
      },

      openDrawer() {
        if (this._drawerOpen) return;
        this._drawerOpen = true;
        const shell = sidebarById("app-sidebar")?.parentElement;
        if (shell?.dataset) shell.dataset.drawer = "open";
        const scrim = sidebarById("sidebar-scrim");
        if (scrim) scrim.hidden = false;
        for (const element of this._inertTargets()) element.inert = true;
        this.translate();
        // Focus stays on the menu button, now the drawer's close button at the same spot.
        sidebarById("sidebar-toggle")?.focus();
      },

      closeDrawer({ returnFocus = true } = {}) {
        if (!this._drawerOpen) return;
        const panel = sidebarById("sidebar-panel");
        const focusInside = panel?.contains?.(document.activeElement) || sidebarById("project-menu")?.contains?.(document.activeElement);
        this._drawerOpen = false;
        const shell = sidebarById("app-sidebar")?.parentElement;
        if (shell?.dataset) delete shell.dataset.drawer;
        const scrim = sidebarById("sidebar-scrim");
        if (scrim) scrim.hidden = true;
        for (const element of this._inertTargets()) element.inert = false;
        this.translate();
        const toggle = sidebarById("sidebar-toggle");
        if (returnFocus || focusInside) toggle?.focus();
        // A dialog opened from the drawer (new project) closes after this and
        // hands focus back to its opener, now hidden: the menu button takes it.
        const dialog = Array.from(document.querySelectorAll?.("dialog[open]") ?? []).find(d => d.matches?.(":modal"));
        dialog?.addEventListener("close", () => setTimeout(() => {
          const active = document.activeElement;
          if (!active || active === document.body || !active.getClientRects?.().length) toggle?.focus();
        }), { once: true });
      },

      // Tab and Shift+Tab wrap inside the open drawer.
      _onDrawerKey(event) {
        if (!this._drawerOpen || event.key !== "Tab") return;
        const sidebar = sidebarById("app-sidebar");
        const items = Array.from(sidebar.querySelectorAll(SIDEBAR_FOCUSABLE))
          .filter(item => !item.inert && item.getClientRects().length > 0 && !item.closest("[hidden], .menu"));
        if (!items.length) return;
        const first = items[0];
        const last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      },

      _searchOpen() {
        return sidebarById("search-toggle")?.getAttribute("aria-expanded") === "true";
      },

      // Phone width: the search field is a row that the top bar's button shows.
      _setSearchOpen(open, { focus = true } = {}) {
        const button = sidebarById("search-toggle");
        if (!button) return;
        button.setAttribute("aria-expanded", String(open));
        const shell = sidebarById("app-sidebar")?.parentElement;
        if (shell?.dataset) {
          if (open) shell.dataset.search = "open";
          else delete shell.dataset.search;
        }
        if (open && focus) sidebarById("search-input")?.focus();
        if (!open) Search.collapse();
      },

      // ── Rail tooltips ──────────────────────────────────────────────────────
      _tooltipText(item) {
        return item.getAttribute("aria-label") || item.querySelector(".app-nav-label")?.textContent || "";
      },

      showTooltip(item) {
        const tip = sidebarById("rail-tooltip");
        if (!tip || this.presentation() !== "rail" || item.getAttribute("aria-expanded") === "true") return;
        tip.textContent = this._tooltipText(item);
        tip.hidden = false;
        this._tooltipItem = item;
        const anchor = item.getBoundingClientRect();
        const rail = sidebarById("app-sidebar").getBoundingClientRect();
        const box = tip.getBoundingClientRect();
        tip.style.left = `${Math.round(rail.right + 8)}px`;
        tip.style.top = `${Math.round(anchor.top + (anchor.height - box.height) / 2)}px`;
      },

      hideTooltip() {
        const tip = sidebarById("rail-tooltip");
        if (tip) tip.hidden = true;
        this._tooltipItem = null;
      },

      // The control's name changed while its tooltip shows (another project,
      // another language chosen with the keyboard): the tooltip says the new one.
      _refreshTooltip() {
        const tip = sidebarById("rail-tooltip");
        if (tip && tip.hidden === false && this._tooltipItem) tip.textContent = this._tooltipText(this._tooltipItem);
      },

      _bindTooltips() {
        const sidebar = sidebarById("app-sidebar");
        if (!sidebar?.querySelectorAll) return;
        for (const item of sidebar.querySelectorAll(".rail-tip")) {
          item.addEventListener("pointerenter", () => this.showTooltip(item));
          item.addEventListener("pointerleave", () => this.hideTooltip());
          item.addEventListener("focus", () => {
            if (item.matches(":focus-visible")) this.showTooltip(item);
          });
          item.addEventListener("blur", () => this.hideTooltip());
          // A menu opening from the item replaces its tooltip.
          item.addEventListener("click", () => this.hideTooltip());
        }
      },

      // ── Rail language menu ────────────────────────────────────────────────
      _bindLanguageMenu() {
        const button = sidebarById("language-menu-btn");
        const menu = sidebarById("language-menu");
        if (!button || !menu) return;
        this._languageMenu = new MenuButton(button, menu, {
          placement: () => this.menuPlacement("language"),
          onOpen: () => {
            this.hideTooltip();
            menu.innerHTML = languageMenuHtml(State.language);
          },
          // The two-way switch (hidden in the rail) applies and remembers the choice.
          onChoose: item => sidebarById("lang-" + item.dataset.language)?.click(),
        });
      },
    };
