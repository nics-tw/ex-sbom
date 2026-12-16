// SPDX-License-Identifier: MIT
// A pressed button takes focus on every engine (shared/pointer-focus.js), and the
// search panel collapses when focus leaves the page from the search area, run
// against small fakes.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp() {
  const elements = new Map();
  const body = { id: "body" };
  const doc = {
    activeElement: body, body,
    addEventListener() {}, querySelector: () => null, querySelectorAll: () => [],
    getElementById: id => {
      if (!elements.has(id)) elements.set(id, { id, hidden: false, listeners: new Map(), addEventListener(type, fn) { this.listeners.set(type, fn); } });
      return elements.get(id);
    },
  };
  const timers = [];
  const sandbox = {
    document: doc, navigator: { language: "en" }, window: {}, console, AbortController, Intl,
    setTimeout(callback) { timers.push(callback); return timers.length; },
    clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + "\n;globalThis.__test = { Search, pressedButtonToFocus, bindPointerFocus };", sandbox);
  const runTimers = () => { while (timers.length) timers.shift()(); };
  return { ...sandbox.__test, doc, runTimers };
}

// A fake element: `tag` and `parent` are enough for closest("button") and contains().
function el(tag, parent = null, attributes = {}) {
  const node = {
    tag, parent, attributes, disabled: false, isConnected: true, focused: null,
    getAttribute: name => attributes[name] ?? null,
    closest(selector) {
      for (let n = this; n; n = n.parent) if (n.tag === selector) return n;
      return null;
    },
    contains(other) {
      for (let n = other; n; n = n.parent) if (n === this) return true;
      return false;
    },
    focus(options) { this.focused = options; },
  };
  return node;
}

test("a pressed button is chosen for focus only when focus is not already on or inside it", () => {
  const { pressedButtonToFocus } = makeApp();
  const button = el("button");
  const icon = el("svg", button);
  const elsewhere = el("input");
  assert.equal(pressedButtonToFocus(icon, elsewhere), button);
  assert.equal(pressedButtonToFocus(button, null), button);
  assert.equal(pressedButtonToFocus(icon, button), null, "focus already on the button (Chromium, keyboard)");
  assert.equal(pressedButtonToFocus(button, icon), null, "focus inside the button");
  assert.equal(pressedButtonToFocus(el("button", null, { "aria-disabled": "true" }), elsewhere), null);
  const disabled = el("button");
  disabled.disabled = true;
  assert.equal(pressedButtonToFocus(disabled, elsewhere), null);
  assert.equal(pressedButtonToFocus(el("label"), elsewhere), null, "not a button");
  assert.equal(pressedButtonToFocus(null, elsewhere), null);
});

test("the listener runs in the capture phase and focuses without scrolling or a focus ring", () => {
  const { bindPointerFocus, doc } = makeApp();
  const calls = [];
  bindPointerFocus({ addEventListener: (type, listener, capture) => calls.push({ type, listener, capture }) });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].type, "click");
  assert.equal(calls[0].capture, true);
  const button = el("button");
  doc.activeElement = doc.body;
  calls[0].listener({ target: el("span", button) });
  assert.deepEqual({ ...button.focused }, { preventScroll: true, focusVisible: false });
});

test("focus leaving the page from the search area collapses the panel; a press inside or a background window does not", () => {
  const { Search, doc, runTimers } = makeApp();
  const popover = doc.getElementById("search-popover");
  const area = el("div");
  const input = el("input", area);
  const out = () => ({ currentTarget: area, target: input, relatedTarget: null });

  // Shift+Tab past the first stop: no element receives focus, none in the area keeps it.
  popover.hidden = false;
  doc.activeElement = input;
  Search.onFocusOut(out());
  doc.activeElement = doc.body;
  runTimers();
  assert.equal(popover.hidden, true);

  // The window goes to the background: the field keeps focus.
  popover.hidden = false;
  doc.activeElement = input;
  Search.onFocusOut(out());
  runTimers();
  assert.equal(popover.hidden, false);

  // A press on a non-focusable part of the panel: focus falls to <body>.
  Search.notePress(true);
  Search.onFocusOut(out());
  doc.activeElement = doc.body;
  runTimers();
  Search.notePress(false);
  assert.equal(popover.hidden, false);

  // A re-rendered (removed) element loses focus without leaving the area.
  const removed = el("button", area);
  removed.isConnected = false;
  Search.onFocusOut({ currentTarget: area, target: removed, relatedTarget: null });
  runTimers();
  assert.equal(popover.hidden, false);
});
