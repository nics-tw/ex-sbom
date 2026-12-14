// SPDX-License-Identifier: MIT

    // ═══════════════════════════════════════════════════════════════════════════
    // POINTER FOCUS — a button pressed with the pointer takes focus on every engine.
    // Chromium focuses a <button> when it is pressed; Safari (and Firefox on macOS)
    // do not, so focus stays where it was or falls back to <body>. Code that
    // remembers the opener of a dialog or menu, puts focus back on a toggle after
    // re-rendering it, or waits for focus to leave an area relies on the pressed
    // button being document.activeElement. This listener runs in the capture
    // phase, before the click's own handlers, and focuses the button when focus
    // is not already on or inside it:
    // - without scrolling, and asking for no focus ring (pointer use);
    // - not for buttons marked aria-disabled="true" (disabled ones fire no click);
    // - keyboard activation and Chromium pointer clicks already have focus there,
    //   so nothing changes for them.
    // Scripts should not call .click() on a visible button to run its action:
    // that would move focus to it.
    // ═══════════════════════════════════════════════════════════════════════════

    export function pressedButtonToFocus(target, active) {
      const button = target?.closest?.("button");
      if (!button || button.disabled || button.getAttribute("aria-disabled") === "true") return null;
      if (button === active || button.contains?.(active)) return null;
      return button;
    }

    export function bindPointerFocus(root = document) {
      root.addEventListener?.("click", event => {
        const button = pressedButtonToFocus(event.target, document.activeElement);
        button?.focus({ preventScroll: true, focusVisible: false });
      }, true);
    }
