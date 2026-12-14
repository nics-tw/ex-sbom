// SPDX-License-Identifier: MIT
// Topology filter (pure functions), the drawer title, and the details drawer's
// request handling, run against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp(language = "en") {
  const elements = new Map();
  const makeEl = () => ({
    listeners: new Map(), attributes: {},
    innerHTML: "", textContent: "", value: "", style: {}, dataset: {}, scrollTop: 0,
    open: false,
    show() { this.open = true; },
    showModal() { this.open = true; },
    close() { this.open = false; },
    focus() {},
    setAttribute(name, value) { this.attributes[name] = String(value); },
    removeAttribute(name) { delete this.attributes[name]; },
    classList: { add() {}, remove() {}, toggle() {}, contains: () => false },
    addEventListener(type, listener) { this.listeners.set(type, listener); },
    appendChild(child) { child.parentNode = this; return child; },
    replaceChildren(...children) { this.textContent = children.map(child => child.textContent ?? String(child)).join(""); },
    querySelector: () => null, querySelectorAll: () => [],
    contains: () => false,
  });
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeEl());
    return elements.get(id);
  };
  const sandbox = {
    document: { addEventListener() {}, getElementById, createElement: makeEl, body: makeEl(), querySelector: () => null, querySelectorAll: () => [] },
    navigator: { language: "en" }, window: {}, console, AbortController,
    setTimeout() {}, clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, Api, i18n, Sbom, ComponentDrawer, drawerTitleParts, previewTitleParts,
      defaultFilter, prepareLevels, filterCounts, isFiltering, levelShown, matchingComponents };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return { ...app, getElementById, makeEl };
}

function deferred() {
  let resolve;
  const promise = new Promise(r => { resolve = r; });
  return { promise, resolve };
}

const topology = [
  { level: 1, components: ["Beta", "delta"], total_vulns: 0, components_with_vuln_dep: ["Beta"] },
  { level: 0, components: ["alpha", "gamma", "alpha-tools"], total_vulns: 2, components_with_vuln: ["alpha"] },
  { level: 2, components: [], total_vulns: 0 },
];

test("filter counts include own and dependency vulnerabilities, per level row", () => {
  const { prepareLevels, filterCounts } = makeApp();
  const levels = prepareLevels(topology);
  assert.deepEqual(Array.from(levels, level => level.level), [0, 1, 2], "levels in order");
  assert.deepEqual({ ...filterCounts(levels) }, { all: 5, vulnerable: 2 });
});

test("switch, level and name combine; the name ignores case and surrounding spaces", () => {
  const { prepareLevels, defaultFilter, isFiltering, levelShown, matchingComponents } = makeApp();
  const [root, first, empty] = prepareLevels(topology);
  const filter = defaultFilter();
  assert.equal(isFiltering(filter), false);
  assert.deepEqual([...matchingComponents(root, filter)], ["alpha", "gamma", "alpha-tools"]);

  filter.scope = "vulnerable";
  assert.equal(isFiltering(filter), true);
  assert.deepEqual([...matchingComponents(root, filter)], ["alpha"]);
  assert.deepEqual([...matchingComponents(first, filter)], ["Beta"]);
  assert.deepEqual([...matchingComponents(empty, filter)], []);

  filter.scope = "all";
  filter.name = "  BET ";
  assert.equal(isFiltering(filter), true);
  assert.deepEqual([...matchingComponents(first, filter)], ["Beta"]);
  filter.name = "alpha";
  assert.deepEqual([...matchingComponents(root, filter)], ["alpha", "alpha-tools"]);
  filter.scope = "vulnerable";
  assert.deepEqual([...matchingComponents(root, filter)], ["alpha"]);

  filter.level = "1";
  assert.equal(levelShown(root, filter), false);
  assert.equal(levelShown(first, filter), true);
  filter.level = "all";
  assert.equal(levelShown(root, filter), true);
  filter.name = "   ";
  filter.scope = "all";
  assert.equal(isFiltering(filter), false, "spaces alone do not filter");
});

test("the drawer title names the SBOM version and, once known, the component version", () => {
  const zh = makeApp("zh");
  assert.equal(zh.drawerTitleParts("lodash", "v1.2.0", "4.17.20").join(""), "元件詳細資訊：lodash（版本：v1.2.0 · 4.17.20）");
  assert.equal(zh.drawerTitleParts("lodash", "v1.2.0", "").join(""), "元件詳細資訊：lodash（版本：v1.2.0）");
  const en = makeApp("en");
  assert.equal(en.drawerTitleParts("lodash", "v1.2.0", "4.17.20").join(""), "Component details for lodash (Version: v1.2.0 · 4.17.20)");
});

test("details opened from the import preview name the chosen file instead of a version", () => {
  const zh = makeApp("zh");
  assert.equal(zh.previewTitleParts("lodash", "cyclonedx-1.7.cdx.json", "4.17.20").join(""), "元件詳細資訊：lodash（預覽：cyclonedx-1.7.cdx.json · 4.17.20）");
  assert.equal(zh.previewTitleParts("lodash", "bom.json", "").join(""), "元件詳細資訊：lodash（預覽：bom.json）");
  assert.equal(zh.previewTitleParts("lodash", "", "4.17.20").join(""), "元件詳細資訊：lodash", "no file name: the component only");
  const en = makeApp("en");
  assert.equal(en.previewTitleParts("lodash", "bom.json", "4.17.20").join(""), "Component details for lodash (Preview: bom.json · 4.17.20)");
});

test("a late details response for an earlier row does not fill the drawer", async () => {
  const { State, Api, ComponentDrawer, getElementById, makeEl } = makeApp();
  State.projectID = "A";
  const pending = new Map();
  Api.getComponent = (_project, _version, component, signal) => {
    const d = deferred();
    pending.set(component, { ...d, signal });
    return d.promise;
  };
  Api.getVulnDep = async () => ({ data: [] });
  const host = makeEl();
  const first = ComponentDrawer.show({ host, sbomName: "v1", component: "old" });
  const second = ComponentDrawer.show({ host, sbomName: "v1", component: "new" });
  assert.equal(pending.get("old").signal.aborted, true, "the earlier request is cancelled");
  pending.get("new").resolve({ data: { name: "new", version: "2.0.0", vulns: [{ id: "CVE-2026-0001" }] } });
  await second;
  pending.get("old").resolve({ data: { name: "old", version: "1.0.0" } });
  await first;
  const body = getElementById("component-drawer-content").innerHTML;
  assert.match(body, /new/);
  assert.doesNotMatch(body, /1\.0\.0/);
  assert.equal(getElementById("component-drawer-title").attributes["aria-label"], "Component details for new (Version: v1 · 2.0.0)");
  assert.match(body, /id="drawer-/, "drawer ids carry their own prefix");
});

test("closing the drawer or leaving the project drops a pending response and tells the list", async () => {
  const { State, Api, ComponentDrawer, getElementById, makeEl } = makeApp();
  State.projectID = "A";
  const d = deferred();
  let signal;
  Api.getComponent = (_p, _v, _c, activeSignal) => { signal = activeSignal; return d.promise; };
  Api.getVulnDep = async () => ({ data: [] });
  const closed = [];
  const request = ComponentDrawer.show({ host: makeEl(), sbomName: "v1", component: "c", onClose: event => closed.push(event.restoreFocus) });
  ComponentDrawer.close({ restoreFocus: false });
  assert.equal(signal.aborted, true);
  d.resolve({ data: { name: "c", version: "1" } });
  await request;
  assert.doesNotMatch(getElementById("component-drawer-content").innerHTML, /cd-info/);
  assert.deepEqual(closed, [false]);
  assert.equal(ComponentDrawer.isOpen(), false);
});

test("filters are kept per open version tab and dropped on close and project reset", () => {
  const { Sbom, Api, defaultFilter } = makeApp();
  Api.getTopology = () => new Promise(() => {});
  const tab = { id: "t" };
  Sbom._filters.set(tab, { ...defaultFilter(), name: "x" });
  assert.equal(Sbom._filters.get(tab).name, "x");
  Sbom.reset();
  assert.equal(Sbom._filters.size, 0);
});
