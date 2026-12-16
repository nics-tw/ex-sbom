// SPDX-License-Identifier: MIT
// The analysis tab bar (version history tab + version tabs), the breadcrumb and
// the version history card header, run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeElement(tag = "div") {
  const classes = new Set();
  const listeners = new Map();
  const el = {
    tagName: tag.toUpperCase(), dataset: {}, style: {}, textContent: "", innerHTML: "",
    children: [], parentNode: null, hidden: false, disabled: false, attributes: {},
    setAttribute(name, value) { this.attributes[name] = String(value); },
    getAttribute(name) { return this.attributes[name] ?? null; },
    focus() {},
    classList: {
      add(...names) { names.forEach(n => classes.add(n)); },
      remove(...names) { names.forEach(n => classes.delete(n)); },
      contains(name) { return classes.has(name); },
      toggle(name, force) { const on = force ?? !classes.has(name); if (on) classes.add(name); else classes.delete(name); return on; },
    },
    appendChild(child) { child.parentNode = this; this.children.push(child); return child; },
    append(...nodes) { nodes.forEach(node => typeof node === "object" && this.appendChild(node)); },
    removeChild(child) { this.children.splice(this.children.indexOf(child), 1); child.parentNode = null; },
    addEventListener(type, listener) { listeners.set(type, listener); },
    fire(type, event = {}) { return listeners.get(type)?.(event); },
    querySelector(selector) {
      if (selector === ".sbom-tab-label") return this.children.find(c => c.className === "sbom-tab-label") ?? null;
      return null;
    },
    querySelectorAll() { return []; },
  };
  return el;
}

function makeApp(language = "en") {
  const elements = new Map();
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeElement());
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: makeElement, body: makeElement(), querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, Sbom, VersionHistory, Api, Breadcrumb, onStateChange, i18n,
      tabAfterClose, tabKeyTarget, historyCountKey };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return { ...app, getElementById };
}

const tabNames = getElementById => getElementById("file-tabs").children.map(tab => tab.dataset.version);
const flush = () => new Promise(resolve => setImmediate(resolve));

test("closing the selected tab selects the tab to its left, ending at the version history tab", () => {
  const { tabAfterClose } = makeApp();
  assert.equal(tabAfterClose(["a", "b", "c"], "c", "c"), "b");
  assert.equal(tabAfterClose(["a", "b", "c"], "b", "b"), "a");
  assert.equal(tabAfterClose(["a", "b", "c"], "a", "a"), null);
  assert.equal(tabAfterClose(["a", "b", "c"], "a", "c"), "c");
  assert.equal(tabAfterClose(["a"], "a", null), null);
});

test("arrow keys wrap, Home and End jump, other keys do nothing", () => {
  const { tabKeyTarget } = makeApp();
  assert.equal(tabKeyTarget("ArrowRight", 0, 3), 1);
  assert.equal(tabKeyTarget("ArrowRight", 2, 3), 0);
  assert.equal(tabKeyTarget("ArrowLeft", 0, 3), 2);
  assert.equal(tabKeyTarget("Home", 2, 3), 0);
  assert.equal(tabKeyTarget("End", 0, 3), 2);
  assert.equal(tabKeyTarget("Enter", 1, 3), -1);
});

test("breadcrumb parts follow project, view, selected tab and compared pair", () => {
  const { Breadcrumb } = makeApp("zh");
  const text = state => Array.from(Breadcrumb.parts(state), part => part.text);
  const tab = { dataset: { version: "v1.2.0" } };
  assert.deepEqual(text({ projectID: 1, projectName: "資安防護入口網", view: "analysis", activeTab: null }), ["資安防護入口網", "SBOM 分析", "已匯入的 SBOM"]);
  assert.deepEqual(text({ projectID: 1, projectName: "資安防護入口網", view: "analysis", activeTab: tab }), ["資安防護入口網", "SBOM 分析", "v1.2.0"]);
  assert.deepEqual(text({ projectID: 1, projectName: "資安防護入口網", view: "diff", comparedPair: null }), ["資安防護入口網", "版本比對"]);
  assert.deepEqual(text({ projectID: 1, projectName: "資安防護入口網", view: "diff", comparedPair: { a: "v1.1.0", b: "v1.2.0" } }), ["資安防護入口網", "版本比對", "v1.1.0 → v1.2.0"]);
  assert.deepEqual(text({ projectID: null, projectName: "", view: "analysis", activeTab: null }), ["SBOM 分析", "已匯入的 SBOM"]);
  assert.equal(Breadcrumb.parts({ projectID: 1, projectName: "p", view: "analysis" })[0].kind, "project");
});

test("the breadcrumb escapes names and marks the last part as current", () => {
  const { Breadcrumb, State, getElementById } = makeApp();
  Object.assign(State, { projectID: 1, projectName: "<b>A&B</b>", view: "analysis", activeTab: null });
  Breadcrumb.render();
  const html = getElementById("breadcrumb-list").innerHTML;
  assert.match(html, /&lt;b&gt;A&amp;B&lt;\/b&gt;/);
  assert.doesNotMatch(html, /<b>/);
  assert.equal((html.match(/aria-current="page"/g) ?? []).length, 1);
  assert.match(html, /aria-current="page"><span class="breadcrumb-text" title="Imported SBOMs">Imported SBOMs</);
  assert.equal(getElementById("breadcrumb").attributes["aria-label"], "Breadcrumb");
});

test("version tabs are tabs: selecting, re-opening and closing keep one selected tab", () => {
  const { Sbom, State, Api, onStateChange, getElementById } = makeApp();
  Api.getTopology = () => new Promise(() => {});
  let renders = 0;
  onStateChange(() => renders++);
  Sbom.addTab("a");
  Sbom.addTab("b");
  Sbom.addTab("c", false);
  assert.deepEqual(Array.from(tabNames(getElementById)), ["a", "b", "c"]);
  assert.equal(State.activeTab.dataset.version, "b");
  const [a, b, c] = getElementById("file-tabs").children;
  const label = tab => tab.querySelector(".sbom-tab-label");
  assert.equal(label(b).attributes.role, "tab");
  assert.equal(label(b).attributes["aria-selected"], "true");
  assert.equal(label(b).attributes.tabindex, "0");
  assert.equal(label(a).attributes["aria-selected"], "false");
  assert.equal(label(a).attributes.tabindex, "-1");
  assert.equal(getElementById("history-tab").attributes["aria-selected"], "false");
  assert.equal(getElementById("history-panel").hidden, true);
  assert.equal(getElementById("tab-content").hidden, false);
  assert.equal(getElementById("tab-content").attributes["aria-labelledby"], label(b).id);
  assert.ok(renders >= 2, "the breadcrumb hears about each selection");

  // Re-opening an open version selects its existing tab.
  Sbom.addTab("a");
  assert.equal(State.activeTab, a);
  assert.equal(getElementById("file-tabs").children.length, 3);

  // Closing another tab keeps the selection; closing the selected one moves left.
  Sbom.removeTab("c");
  assert.equal(State.activeTab, a);
  Sbom.selectTab(b);
  Sbom.removeTab("b");
  assert.equal(State.activeTab, a);
  Sbom.removeTab("a");
  assert.equal(State.activeTab, null);
  assert.equal(getElementById("history-tab").attributes["aria-selected"], "true");
  assert.equal(getElementById("history-tab").attributes.tabindex, "0");
  assert.equal(getElementById("history-panel").hidden, false);
  assert.equal(getElementById("tab-content").hidden, true);
  assert.equal(c.parentNode, null);
});

test("the close button is a pointer target outside the tab order", async () => {
  const { Sbom, Api, getElementById } = makeApp();
  Api.getTopology = () => new Promise(() => {});
  Sbom.addTab("a");
  Sbom.addTab("b");
  const [a, b] = getElementById("file-tabs").children;
  const close = b.children[2];
  assert.equal(close.attributes.tabindex, "-1");
  assert.equal(close.attributes["aria-hidden"], "true");
  await close.fire("click", { stopPropagation() {} });
  assert.deepEqual(Array.from(tabNames(getElementById)), ["a"]);
  assert.equal(a.classList.contains("tab-active"), true);
});

test("project reset closes every version tab and selects the version history tab", () => {
  const { Sbom, State, Api, getElementById } = makeApp();
  Api.getTopology = () => new Promise(() => {});
  Sbom.addTab("a");
  Sbom.reset();
  assert.equal(State.activeTab, null);
  assert.equal(State.uploadedFiles.size, 0);
  assert.equal(getElementById("history-tab").attributes["aria-selected"], "true");
  assert.equal(getElementById("tab-content").innerHTML, "");
});

test("the history card header shows the whole list's count and enables 匯入 SBOM when it may be used", async () => {
  const { VersionHistory, State, Api, historyCountKey, getElementById } = makeApp("zh");
  assert.equal(historyCountKey(1), "historyCountOne");
  assert.equal(historyCountKey(12), "historyCount");
  const count = getElementById("version-history-count");
  const add = getElementById("select-sbom-btn");

  await VersionHistory.load();
  assert.equal(add.disabled, true, "no project selected");
  assert.equal(count.hidden, true);

  State.projectID = "A";
  let resolve;
  Api.listVersions = () => new Promise(r => { resolve = r; });
  const loading = VersionHistory.load();
  assert.equal(add.disabled, true, "list loading");
  assert.equal(count.hidden, true);
  const versions = Array.from({ length: 12 }, (_, i) => ({ version: `v${i}`, created_at: "2026-01-01T00:00:00Z" }));
  resolve({ data: versions });
  await loading;
  assert.equal(add.disabled, false);
  assert.equal(count.hidden, false);
  assert.equal(count.textContent, "共 12 個版本", "counts all versions, not the 10 on the page");

  Api.listVersions = async () => ({ data: [] });
  await VersionHistory.load();
  assert.equal(add.disabled, false, "empty list");
  assert.equal(count.hidden, true);
  assert.match(getElementById("version-history-list").innerHTML, /尚無版本，請先匯入 SBOM。/);

  Api.listVersions = async () => { throw new Error("<b>raw</b>"); };
  await VersionHistory.load();
  await flush();
  const html = getElementById("version-history-list").innerHTML;
  assert.equal(add.disabled, false, "a failed list keeps 匯入 SBOM usable");
  assert.equal(count.hidden, true);
  assert.match(html, /role="alert"[^>]*>無法載入版本，請再試一次。</);
  assert.match(html, /重試/);
  assert.doesNotMatch(html, /raw/);
});
