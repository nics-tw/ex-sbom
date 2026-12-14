// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // TUTORIAL — the 操作教學 view (markup in templates/index.html). MainTab shows
    // and hides it like the other views; this part keeps the address in step:
    // - the page opened on …#tutorial starts in the tutorial;
    // - while it is shown the address ends in #tutorial (reload and sharing keep
    //   it), leaving it drops the fragment; each switch is one history entry, so
    //   Back and Forward move between the tutorial and the view before it;
    // - "On this page" moves focus to the heading without touching the address.
    // ═══════════════════════════════════════════════════════════════════════════

    const TUTORIAL_FRAGMENT = "#tutorial";

    export function isTutorialAddress(hash) {
      return hash === TUTORIAL_FRAGMENT;
    }

    // The address to record after a view change, or null when the current one
    // already fits: the tutorial adds #tutorial, any other view drops it.
    export function tutorialAddress(view, { pathname, search, hash }) {
      const shown = view === "tutorial";
      if (shown === isTutorialAddress(hash)) return null;
      return pathname + search + (shown ? TUTORIAL_FRAGMENT : "");
    }

    // A press the page handles itself; with a modifier key or another button the
    // link opens the tutorial in a new tab or window as links do.
    export function isPlainClick(event) {
      return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
    }

    export const Tutorial = {
      // open(): show the tutorial; leave(): back to the view it was opened from.
      bind({ open, leave }) {
        document.getElementById("tutorial-btn")?.addEventListener("click", event => {
          if (!isPlainClick(event)) return;
          event.preventDefault();
          open();
          globalThis.scrollTo?.(0, 0);
        });
        globalThis.addEventListener?.("popstate", () => {
          const wanted = isTutorialAddress(globalThis.location?.hash);
          if (wanted && State.view !== "tutorial") open();
          else if (!wanted && State.view === "tutorial") leave();
        });
        document.querySelector?.("#panel-tutorial .tutorial-toc")?.addEventListener("click", event => {
          const link = event.target.closest?.("a[href^='#']");
          const heading = link && document.getElementById(link.getAttribute("href").slice(1));
          if (!heading) return;
          event.preventDefault();
          heading.scrollIntoView?.({ block: "start" });
          heading.focus({ preventScroll: true });
        });
      },

      // Whether the page was opened on the tutorial's address.
      requested() {
        return isTutorialAddress(globalThis.location?.hash);
      },

      // Called after every state change: the address follows the view.
      onStateChange() {
        const location = globalThis.location;
        if (!location || !globalThis.history?.pushState) return;
        const next = tutorialAddress(State.view, location);
        if (next !== null) globalThis.history.pushState(null, "", next);
      },
    };
