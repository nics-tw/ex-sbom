// SPDX-License-Identifier: MIT
// The tutorial view: its address helpers, the bold markup of its strings, the
// breadcrumb, and MainTab leaving the view under the tutorial untouched (also
// across a project switch), run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp({ language = "en", hash = "" } = {}) {
  const elements = new Map();
  const makeElement = (id = null) => ({
    id, dataset: {}, style: {}, textContent: "", innerHTML: "", hidden: false, attributes: {}, classes: new Set(),
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] ?? null; },
    removeAttribute(name) { delete this.attributes[name]; },
    focus() {},
    get classList() {
      const classes = this.classes;
      return {
        add: name => classes.add(name), remove: name => classes.delete(name), contains: name => classes.has(name),
        toggle: (name, force) => { const on = force ?? !classes.has(name); if (on) classes.add(name); else classes.delete(name); return on; },
      };
    },
    addEventListener() {},
    querySelector() { return null; },
    querySelectorAll() { return []; },
  });
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const pushed = [];
  const location = { pathname: "/", search: "", hash };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: () => makeElement(), body: makeElement(), querySelector: () => null, querySelectorAll: () => [] },
    navigator: { language }, window: {}, console, AbortController,
    location,
    history: {
      state: null,
      pushState(state, title, url) { this.state = state; pushed.push(url); location.hash = url.includes("#") ? url.slice(url.indexOf("#")) : ""; },
      replaceState(state) { this.state = state; },
    },
    setTimeout() {}, clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, MainTab, Breadcrumb, Tutorial, VersionHistory, Diff, i18n, boldMarkup,
      tutorialAddress, isTutorialAddress, isPlainClick, entryState, entryView };`, sandbox);
  const app = sandbox.__test;
  app.State.language = language;
  return { ...app, getElementById, pushed, location, history: sandbox.history };
}

test("the address helpers: #tutorial while the tutorial is shown, nothing otherwise", () => {
  const { tutorialAddress, isTutorialAddress } = makeApp();
  assert.equal(isTutorialAddress("#tutorial"), true);
  assert.equal(isTutorialAddress("#tutorial-why"), false);
  assert.equal(isTutorialAddress(""), false);
  assert.equal(tutorialAddress("tutorial", { pathname: "/", search: "", hash: "" }), "/#tutorial");
  assert.equal(tutorialAddress("tutorial", { pathname: "/", search: "?a=1", hash: "#x" }), "/?a=1#tutorial");
  assert.equal(tutorialAddress("tutorial", { pathname: "/", search: "", hash: "#tutorial" }), null);
  assert.equal(tutorialAddress("analysis", { pathname: "/", search: "?a=1", hash: "#tutorial" }), "/?a=1");
  assert.equal(tutorialAddress("diff", { pathname: "/", search: "", hash: "" }), null);
});

test("only a plain left click is handled in the page", () => {
  const { isPlainClick } = makeApp();
  const click = extra => ({ button: 0, metaKey: false, ctrlKey: false, shiftKey: false, altKey: false, ...extra });
  assert.equal(isPlainClick(click()), true);
  for (const extra of [{ button: 1 }, { metaKey: true }, { ctrlKey: true }, { shiftKey: true }, { altKey: true }]) {
    assert.equal(isPlainClick(click(extra)), false, JSON.stringify(extra));
  }
});

test("bold markup: everything escaped first, then **…** in <strong>", () => {
  const { boldMarkup } = makeApp();
  assert.equal(boldMarkup("Click **Choose file** and **Preview**."), "Click <strong>Choose file</strong> and <strong>Preview</strong>.");
  assert.equal(boldMarkup("點擊**「預覽」**。"), "點擊<strong>「預覽」</strong>。");
  assert.equal(boldMarkup('**<img src=x onerror="a">** & \'q\''), "<strong>&lt;img src=x onerror=&quot;a&quot;&gt;</strong> &amp; &#39;q&#39;");
  assert.equal(boldMarkup("no marks, a single * star"), "no marks, a single * star");
});

test("the tutorial strings are complete in both languages and mark control names as written", () => {
  const { i18n } = makeApp();
  const keys = Object.keys(i18n.data.en).filter(key => key.startsWith("tutorial") && key !== "tutorialBtn");
  assert.equal(keys.length, 45);
  for (const key of keys) assert.ok(i18n.data.zh[key], key);
  // Chinese names a control with 「」 inside the bold marks; English uses bold only.
  for (const key of keys.filter(key => /^tutorialStep\d$/.test(key))) {
    for (const [, name] of i18n.data.zh[key].matchAll(/\*\*(.+?)\*\*/g)) assert.match(name, /^「.+」$/, key);
    for (const [, name] of i18n.data.en[key].matchAll(/\*\*(.+?)\*\*/g)) assert.doesNotMatch(name, /['「]/, key);
  }
  assert.equal(i18n.data.zh.tutorialBtn, "操作教學");
});

test("the breadcrumb of the tutorial is only its name, whatever the project", () => {
  const { Breadcrumb, State } = makeApp({ language: "zh" });
  State.language = "zh";
  assert.deepEqual(JSON.parse(JSON.stringify(Breadcrumb.parts({ projectID: 1, projectName: "p", view: "tutorial" }))), [{ kind: "view", text: "操作教學" }]);
  assert.deepEqual(JSON.parse(JSON.stringify(Breadcrumb.parts({ noProjects: true, view: "tutorial" }))), [{ kind: "view", text: "操作教學" }]);
});

test("the tutorial covers the view it was opened from and returns to it untouched", () => {
  const { MainTab, State, VersionHistory, Diff, getElementById, pushed } = makeApp();
  const calls = [];
  VersionHistory.load = () => calls.push("history.load");
  VersionHistory.invalidate = () => calls.push("history.invalidate");
  Diff.openInPanel = () => calls.push("diff.open");
  Diff.cancel = () => calls.push("diff.cancel");

  MainTab.show("diff");
  assert.deepEqual(calls.splice(0), ["history.invalidate", "diff.open"]);
  MainTab.show("tutorial");
  assert.equal(State.view, "tutorial");
  assert.deepEqual(calls.splice(0), []);
  assert.equal(getElementById("panel-tutorial").classes.has("hidden"), false);
  assert.equal(getElementById("panel-diff").classes.has("hidden"), true);
  assert.equal(getElementById("analysis-tabbar").classes.has("hidden"), true);
  assert.equal(getElementById("tutorial-btn").attributes["aria-current"], "page");
  assert.equal(getElementById("main-tab-diff").attributes["aria-pressed"], "false");

  // Back to the same view: nothing reloads, so the compared pair stays.
  MainTab.leaveTutorial();
  assert.equal(State.view, "diff");
  assert.deepEqual(calls.splice(0), []);
  assert.equal(getElementById("tutorial-btn").attributes["aria-current"], "false");
  assert.equal(getElementById("main-tab-diff").attributes["aria-pressed"], "true");

  // To the other view: as a switch between the two views always did.
  MainTab.show("tutorial");
  MainTab.show("analysis");
  assert.deepEqual(calls.splice(0), ["diff.cancel", "history.load"]);
  assert.deepEqual(pushed, []);
});

test("a project switch keeps the tutorial and resets the analysis behind it", () => {
  const { MainTab, State, VersionHistory, Diff } = makeApp();
  const calls = [];
  VersionHistory.load = () => calls.push("history.load");
  VersionHistory.invalidate = () => calls.push("history.invalidate");
  Diff.openInPanel = () => calls.push("diff.open");
  Diff.cancel = () => calls.push("diff.cancel");

  MainTab.show("diff");
  MainTab.show("tutorial");
  calls.splice(0);
  MainTab.showProject();
  assert.equal(State.view, "tutorial");
  assert.deepEqual(calls.splice(0), ["diff.cancel", "history.invalidate"]);
  // Leaving now shows the new project's analysis, loaded afresh.
  MainTab.leaveTutorial();
  assert.equal(State.view, "analysis");
  assert.deepEqual(calls.splice(0), ["diff.cancel", "history.load"]);
  // Without the tutorial a switch shows the analysis as before.
  MainTab.showProject();
  assert.equal(State.view, "analysis");
  assert.deepEqual(calls.splice(0), ["diff.cancel", "history.load"]);
});

test("the address follows the view: one entry per switch, none when it already fits", () => {
  const { MainTab, Tutorial, pushed, location } = makeApp();
  const step = view => { MainTab.show(view); Tutorial.onStateChange(); };
  step("tutorial");
  assert.deepEqual(pushed, ["/#tutorial"]);
  Tutorial.onStateChange();
  assert.deepEqual(pushed, ["/#tutorial"]);
  step("analysis");
  assert.deepEqual(pushed, ["/#tutorial", "/"]);
  assert.equal(location.hash, "");
  step("diff");
  assert.deepEqual(pushed, ["/#tutorial", "/"]);
  assert.equal(Tutorial.requested(), false);
  location.hash = "#tutorial";
  assert.equal(Tutorial.requested(), true);
});

test("a project that finishes loading keeps the view chosen meanwhile; a switch shows the analysis", () => {
  const { MainTab, State } = makeApp();
  MainTab.show("diff");
  MainTab.showProject({ keepView: true });
  assert.equal(State.view, "diff");
  MainTab.showProject();
  assert.equal(State.view, "analysis");
  MainTab.show("analysis");
  MainTab.showProject({ keepView: true });
  assert.equal(State.view, "analysis");
});

test("an entry outside the tutorial records its view; the tutorial's entries record none", () => {
  const { entryState, entryView, MainTab, Tutorial, history, pushed } = makeApp();
  assert.deepEqual({ ...entryState("diff") }, { view: "diff" });
  assert.equal(entryState("tutorial"), null);
  assert.equal(entryView({ view: "analysis" }), "analysis");
  assert.equal(entryView({ view: "diff" }), "diff");
  for (const state of [null, undefined, {}, { view: "tutorial" }, { view: "other" }, "diff"]) assert.equal(entryView(state), null);

  // Switching between the two views rewrites the current entry, without a new one.
  MainTab.show("diff");
  Tutorial.onStateChange();
  assert.equal(history.state?.view, "diff");
  assert.equal(pushed.length, 0);
  // Into the tutorial: a new entry without a view; out of it: a new entry with the view shown.
  MainTab.show("tutorial");
  Tutorial.onStateChange();
  assert.equal(history.state, null);
  MainTab.show("analysis");
  Tutorial.onStateChange();
  assert.equal(history.state?.view, "analysis");
  assert.deepEqual(pushed, ["/#tutorial", "/"]);
});

test("leaving the tutorial goes to the view the entry recorded, else to the view behind it", () => {
  const { MainTab, State } = makeApp();
  MainTab.show("diff");
  MainTab.show("tutorial");
  MainTab.leaveTutorial();
  assert.equal(State.view, "diff");
  MainTab.show("tutorial");
  MainTab.leaveTutorial("analysis");
  assert.equal(State.view, "analysis");
});
