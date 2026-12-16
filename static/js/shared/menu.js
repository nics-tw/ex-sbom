// SPDX-License-Identifier: MIT

    // ═══════════════════════════════════════════════════════════════════════════
    // MENU BUTTON — a button that opens a menu of actions (WAI-ARIA menu button).
    // Knows nothing about what the items do: the owner renders the items and gets
    // the chosen one back. Behaviour:
    // - the button: Enter, Space or ↓ open on the first item, ↑ on the last; a
    //   click toggles; aria-expanded follows the menu;
    // - the menu: ↑/↓ move and wrap, Home/End, a typed character moves to the next
    //   item starting with it, Enter/Space choose, Esc closes; Tab and Shift+Tab
    //   close it too, so focus never moves on into the page behind it;
    // - closing returns focus to the button, except after a press outside the menu,
    //   which leaves focus where that press put it;
    // - the menu is placed below the button (above it when there is no room) or,
    //   for a button in a narrow column, beside it; it is kept inside the
    //   viewport and kept in place while the page scrolls.
    // ═══════════════════════════════════════════════════════════════════════════

    const MENU_ITEM = '[role="menuitem"], [role="menuitemradio"], [role="menuitemcheckbox"]';

    // Index of the item a navigation key moves focus to, or -1 for other keys.
    export function menuKeyTarget(key, index, count) {
      if (!count) return -1;
      if (key === "ArrowDown") return (index + 1) % count;
      if (key === "ArrowUp") return (index - 1 + count) % count;
      if (key === "Home") return 0;
      if (key === "End") return count - 1;
      return -1;
    }

    // Index of the next item, after `index` and wrapping, whose label starts with
    // the typed character (case-insensitive); -1 when none does.
    export function menuTypeaheadTarget(labels, index, char) {
      const wanted = char.toLocaleLowerCase();
      for (let step = 1; step <= labels.length; step++) {
        const candidate = (index + step) % labels.length;
        if (labels[candidate].trim().toLocaleLowerCase().startsWith(wanted)) return candidate;
      }
      return -1;
    }

    // Where the menu goes: `gap` below the anchor (above it when it does not fit
    // below and there is more room above), its start edge `offset` from the
    // anchor's (align "start") or its end edge lined up with the anchor's
    // (align "end"), kept `margin` inside the viewport. maxHeight is the room it has.
    // side "end": `gap` after the anchor's end edge instead, its top `offset`
    // below the anchor's top (align "start") or its bottom `offset` below the
    // anchor's bottom (align "end"), moved up or down to stay inside the viewport.
    export function menuPlacement(anchor, size, viewport, { gap = 8, offset = 0, margin = 8, align = "start", side = "below" } = {}) {
      if (side === "end") {
        const maxHeight = Math.max(0, viewport.height - 2 * margin);
        const height = Math.min(size.height, maxHeight);
        const wanted = align === "end" ? anchor.bottom + offset - height : anchor.top + offset;
        const top = Math.min(Math.max(wanted, margin), viewport.height - margin - height);
        const maxLeft = Math.max(margin, viewport.width - margin - size.width);
        const left = Math.min(Math.max(anchor.right + gap, margin), maxLeft);
        return { top: Math.round(top), left: Math.round(left), maxHeight: Math.floor(maxHeight) };
      }
      const below = viewport.height - anchor.bottom - gap - margin;
      const above = anchor.top - gap - margin;
      const up = size.height > below && above > below;
      const maxHeight = Math.max(0, up ? above : below);
      const height = Math.min(size.height, maxHeight);
      const top = up ? anchor.top - gap - height : anchor.bottom + gap;
      const maxLeft = Math.max(margin, viewport.width - margin - size.width);
      const start = align === "end" ? anchor.right - size.width + offset : anchor.left + offset;
      const left = Math.min(Math.max(start, margin), maxLeft);
      return { top: Math.round(top), left: Math.round(left), maxHeight: Math.floor(maxHeight) };
    }

    // The menus that are open, so a change of layout can close them: a menu
    // stays where its button was when the button moves or goes away.
    const openMenus = new Set();

    export function closeOpenMenus() {
      for (const menu of Array.from(openMenus)) menu.close({ returnFocus: false });
    }

    export class MenuButton {
      // button: the trigger; menu: the role="menu" element (hidden while closed).
      // onOpen() fills the menu just before it shows; onChoose(item) runs after
      // the menu closed, with focus already back on the button. offset, gap and
      // align are passed to menuPlacement; placement(), when given, returns
      // options that replace them each time the menu is placed.
      constructor(button, menu, { onOpen = () => {}, onChoose = () => {}, offset = 0, gap = 8, align = "start", placement = null } = {}) {
        this.button = button;
        this.menu = menu;
        this.onOpen = onOpen;
        this.onChoose = onChoose;
        this.offset = offset;
        this.gap = gap;
        this.align = align;
        this.placement = placement;
        this.isOpen = false;
        // The menu's own scrolling is not a reason to place it again.
        this._place = event => {
          if (event?.type === "scroll" && this.menu.contains?.(event.target)) return;
          this.place();
        };
        this._outside = event => {
          if (!this.isOpen) return;
          const target = event.target;
          if (this.menu.contains(target) || this.button.contains(target)) return;
          this.close({ returnFocus: false });
        };
        button.setAttribute("aria-haspopup", "menu");
        button.setAttribute("aria-expanded", "false");
        button.addEventListener("click", () => (this.isOpen ? this.close() : this.open("first")));
        button.addEventListener("keydown", event => this._onButtonKey(event));
        menu.addEventListener("keydown", event => this._onMenuKey(event));
        menu.addEventListener("click", event => {
          const item = event.target.closest?.(MENU_ITEM);
          if (item) this.choose(item);
        });
      }

      items() {
        return Array.from(this.menu.querySelectorAll(MENU_ITEM))
          .filter(item => !item.hidden && !item.closest("[hidden]"));
      }

      open(focus = "first") {
        if (!this.isOpen) {
          this.onOpen();
          this.isOpen = true;
          openMenus.add(this);
          this.menu.hidden = false;
          this.button.setAttribute("aria-expanded", "true");
          this.place();
          document.addEventListener("pointerdown", this._outside, true);
          globalThis.addEventListener?.("resize", this._place);
          globalThis.addEventListener?.("scroll", this._place, true);
        }
        const items = this.items();
        const target = focus === "last" ? items[items.length - 1] : items[0];
        target?.focus();
      }

      // The owner's items changed while the menu is open: fill it again. Focus
      // stays in the menu, on the same item (told by its data attributes), or on
      // the first one when that item is gone.
      refresh() {
        if (!this.isOpen) return;
        const key = item => JSON.stringify(Object.entries({ ...item.dataset }).sort());
        const focused = this.items().find(item => item === document.activeElement);
        const wanted = focused ? key(focused) : null;
        this.onOpen();
        this.place();
        if (wanted === null) return;
        const items = this.items();
        (items.find(item => key(item) === wanted) ?? items[0])?.focus();
      }

      close({ returnFocus = true } = {}) {
        if (!this.isOpen) return;
        this.isOpen = false;
        openMenus.delete(this);
        this.menu.hidden = true;
        this.button.setAttribute("aria-expanded", "false");
        document.removeEventListener?.("pointerdown", this._outside, true);
        globalThis.removeEventListener?.("resize", this._place);
        globalThis.removeEventListener?.("scroll", this._place, true);
        if (returnFocus) this.button.focus();
      }

      choose(item) {
        if (item.getAttribute("aria-disabled") === "true") return;
        this.close();
        this.onChoose(item);
      }

      place() {
        if (!this.isOpen || !this.button.getBoundingClientRect) return;
        // The height limit stays while measuring: without it the menu would
        // grow to its full length and lose its scroll position.
        const style = this.menu.style;
        const anchor = this.button.getBoundingClientRect();
        const box = this.menu.getBoundingClientRect();
        const viewport = { width: document.documentElement.clientWidth, height: document.documentElement.clientHeight };
        const options = { offset: this.offset, gap: this.gap, align: this.align, ...(this.placement?.() ?? {}) };
        // Full height: the content (also the part a max height would hide) plus the border.
        const height = this.menu.scrollHeight + Math.max(0, box.height - this.menu.clientHeight);
        const spot = menuPlacement(anchor, { width: box.width, height }, viewport, options);
        style.top = `${spot.top}px`;
        style.left = `${spot.left}px`;
        style.maxBlockSize = `${spot.maxHeight}px`;
      }

      _onButtonKey(event) {
        if (event.key === "ArrowDown" || event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          this.open("first");
        } else if (event.key === "ArrowUp") {
          event.preventDefault();
          this.open("last");
        }
      }

      _onMenuKey(event) {
        const items = this.items();
        const index = items.indexOf(document.activeElement);
        const target = menuKeyTarget(event.key, index, items.length);
        if (target >= 0) {
          event.preventDefault();
          items[target].focus();
        } else if (event.key === "Escape") {
          event.preventDefault();
          event.stopPropagation();
          this.close();
        } else if (event.key === "Tab") {
          event.preventDefault();
          this.close();
        } else if ((event.key === "Enter" || event.key === " ") && index >= 0) {
          event.preventDefault();
          this.choose(items[index]);
        } else if (event.key.length === 1 && event.key !== " " && !event.ctrlKey && !event.metaKey && !event.altKey) {
          const next = menuTypeaheadTarget(items.map(item => item.textContent), index, event.key);
          if (next >= 0) {
            event.preventDefault();
            items[next].focus();
          }
        }
      }
    }
