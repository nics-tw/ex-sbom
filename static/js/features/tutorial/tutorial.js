// SPDX-License-Identifier: MIT

import { State } from "../../shared/state.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // TUTORIAL — the 操作教學 view (markup in templates/index.html). MainTab shows
    // and hides it like the other views; this part keeps the address in step:
    // - the page opened on …#tutorial starts in the tutorial;
    // - while it is shown the address ends in #tutorial (reload and sharing keep
    //   it), leaving it drops the fragment; each switch is one history entry, so
    //   Back and Forward move between the tutorial and the other views;
    // - an entry without the fragment remembers which view it showed, so Back
    //   and Forward return to that view and not to the one shown last;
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

    // What a history entry remembers: the view it shows, for entries outside the
    // tutorial (the tutorial's entries are told by their address).
    export function entryState(view) {
      return view === "tutorial" ? null : { view };
    }

    // The view a history entry showed, or null when it did not record one.
    export function entryView(state) {
      const view = state?.view;
      return view === "analysis" || view === "diff" ? view : null;
    }

    // The modal dialog in front (the one holding focus, else the last one), or null.
    function frontDialog() {
      const dialogs = Array.from(document.querySelectorAll?.("dialog:modal") ?? []);
      return dialogs.find(dialog => dialog.contains(document.activeElement)) ?? dialogs.at(-1) ?? null;
    }

    // A press the page handles itself; with a modifier key or another button the
    // link opens the tutorial in a new tab or window as links do.
    export function isPlainClick(event) {
      return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
    }

    export const Tutorial = {
      // open(): show the tutorial; leave(view): back to `view`, or to the view the
      // tutorial was opened from when the entry recorded none; show(view): another
      // view outside the tutorial.
      bind({ open, leave, show }) {
        document.getElementById("tutorial-btn")?.addEventListener("click", event => {
          if (!isPlainClick(event)) return;
          event.preventDefault();
          open();
          globalThis.scrollTo?.(0, 0);
        });
        // The skip link moves focus to the main area itself. Following its
        // #main-content address would add a history entry that is no view: in
        // the tutorial it would replace #tutorial, and Back would stop on it.
        document.querySelector?.(".site-skip")?.addEventListener("click", event => {
          const main = document.getElementById("main-content");
          if (!isPlainClick(event) || !main) return;
          event.preventDefault();
          main.focus({ preventScroll: true });
          main.scrollIntoView?.({ block: "start" });
        });
        globalThis.addEventListener?.("popstate", event => {
          // With a dialog open, Back and Forward dismiss it as Esc does (a busy
          // dialog stays) and the view stays, so nothing changes under a dialog;
          // the address is put back in step with the view.
          const dialog = frontDialog();
          if (dialog) {
            this.onStateChange();
            dialog.dispatchEvent(new Event("cancel", { cancelable: true }));
            return;
          }
          if (isTutorialAddress(globalThis.location?.hash)) {
            if (State.view !== "tutorial") open();
            return;
          }
          const view = entryView(event?.state);
          if (State.view === "tutorial") leave(view);
          else if (view && view !== State.view) show(view);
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

      // Called after every state change: the address follows the view, and the
      // current entry records the view it shows.
      onStateChange() {
        const location = globalThis.location;
        const history = globalThis.history;
        if (!location || !history?.pushState) return;
        const next = tutorialAddress(State.view, location);
        if (next !== null) history.pushState(entryState(State.view), "", next);
        else if (State.view !== "tutorial" && entryView(history.state) !== State.view) {
          history.replaceState?.(entryState(State.view), "");
        }
      },
    };
