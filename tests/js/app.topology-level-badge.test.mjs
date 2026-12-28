// SPDX-License-Identifier: MIT
// The count in a topology level's header: 「N 個漏洞」, 「未查詢」 when no
// component of the level was queried, else 「沒有漏洞」.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

// Just enough of an element for buildLevelPanel and buildRows.
class FakeElement {
  constructor(tag) {
    this.tagName = tag.toUpperCase();
    this.children = [];
    this.attributes = {};
    this.dataset = {};
    this.className = "";
    this.textContent = "";
    this.hidden = false;
    this.classList = { add: name => { this.className = `${this.className} ${name}`.trim(); } };
  }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  appendChild(child) { this.children.push(child); return child; }
  append(...children) { this.children.push(...children); }
  replaceChildren(...children) { this.children = children; }
  addEventListener() {}
  querySelector(selector) {
    const name = selector.replace(/^\./, "");
    for (const child of this.children) {
      if (child.className.split(" ").includes(name)) return child;
      const found = child.querySelector(selector);
      if (found) return found;
    }
    return null;
  }
}

function makeApp(language = "en") {
  const sandbox = {
    document: {
      addEventListener() {}, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [],
      createElement: tag => new FakeElement(tag),
    },
    navigator: { language: "en" }, window: {}, console, AbortController,
    setTimeout() {}, clearTimeout() {},
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { i18n, levelBadge, buildLevelPanel, SbomModal };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  return app;
}

// Values from the sandbox come from another realm: compare as plain JSON.
const same = (actual, expected) => assert.deepEqual(JSON.parse(JSON.stringify(actual)), expected);
const row = { open() {}, isSelected: () => false, built() {} };
const headerBadge = panel => panel.element.children[0].querySelector(".topology-group-count").children[0];

const level = fields => ({ level: 1, components: ["a@1", "b@2"], total_vulns: 0, ...fields });

test("every component of the level not queried and no vulnerabilities: 「未查詢」", () => {
  const { levelBadge } = makeApp();
  same(levelBadge(level({ components_unqueried: ["a@1", "b@2"] })), ["queryNotQueried"]);
  // Order and extra names in the list do not matter.
  same(levelBadge(level({ components_unqueried: ["b@2", "x@9", "a@1"] })), ["queryNotQueried"]);
});

test("only some components not queried: still 「沒有漏洞」", () => {
  const { levelBadge } = makeApp();
  same(levelBadge(level({ components_unqueried: ["a@1"] })), ["noVulnerabilities"]);
});

test("vulnerabilities in the level: the count, whether or not components were not queried", () => {
  const { levelBadge } = makeApp();
  same(levelBadge(level({ total_vulns: 3 })), ["vulnerabilities", 3]);
  same(levelBadge(level({ total_vulns: 2, components_unqueried: ["a@1"] })), ["vulnerabilities", 2]);
  same(levelBadge(level({ total_vulns: 1, components_unqueried: ["a@1", "b@2"] })), ["vulnerabilities", 1]);
});

test("no list of components not queried, or no components: 「沒有漏洞」", () => {
  const { levelBadge } = makeApp();
  same(levelBadge(level({})), ["noVulnerabilities"]);
  same(levelBadge(level({ components_unqueried: [] })), ["noVulnerabilities"]);
  same(levelBadge(level({ components: [], components_unqueried: [] })), ["noVulnerabilities"]);
});

test("the level header shows 「未查詢」 when nothing was queried, in both languages", () => {
  const zh = makeApp("zh");
  const unqueried = headerBadge(zh.buildLevelPanel(level({ components_unqueried: ["a@1", "b@2"] }), row));
  assert.equal(unqueried.textContent, "未查詢");
  assert.equal(unqueried.dataset.i18n, "queryNotQueried");
  assert.equal(unqueried.dataset.i18nArgs, undefined);

  const en = makeApp("en");
  assert.equal(headerBadge(en.buildLevelPanel(level({ components_unqueried: ["a@1", "b@2"] }), row)).textContent, "Not queried");
});

test("the level header keeps 「沒有漏洞」 and 「N 個漏洞」 otherwise", () => {
  const zh = makeApp("zh");
  const none = headerBadge(zh.buildLevelPanel(level({ components_unqueried: ["a@1"] }), row));
  assert.equal(none.dataset.i18n, "noVulnerabilities");
  const some = headerBadge(zh.buildLevelPanel(level({ total_vulns: 4, components_unqueried: ["a@1", "b@2"] }), row));
  assert.equal(some.dataset.i18n, "vulnerabilities");
  assert.equal(some.dataset.i18nArgs, "[4]");
});

const previewBadges = (app, bomResult) => {
  const container = new FakeElement("div");
  app.SbomModal._renderPreviewTopology(container, bomResult);
  return container.children[0].children.map(panel => {
    const { i18n, i18nArgs } = panel.children[0].children[1].dataset;
    return i18nArgs ? [i18n, JSON.parse(i18nArgs)] : i18n;
  });
};

test("the import preview's level headers follow the same rule", () => {
  const app = makeApp("zh");
  const DependencyLevel = { 0: ["a@1"], 1: ["b@2", "c@3"], 2: ["d@4", "e@5"] };
  const ComponentInfo = {
    "a@1": { vuln_number: 2, query_status: "completed" },
    "b@2": { vuln_number: 0, query_status: "not_run" },
    "c@3": { vuln_number: 0, query_status: "not_run" },
    "d@4": { vuln_number: 0, query_status: "not_run" },
    "e@5": { vuln_number: 0, query_status: "completed" },
  };
  same(previewBadges(app, { DependencyLevel, ComponentInfo, report_source: { query_status: "partial" } }),
    [["vulnerabilities", [2]], "queryNotQueried", "noVulnerabilities"]);
  same(previewBadges(app, { DependencyLevel, ComponentInfo: {}, report_source: { query_status: "not_run" } }),
    ["queryNotQueried", "queryNotQueried", "queryNotQueried"]);
  same(previewBadges(app, { DependencyLevel, ComponentInfo, report_source: { query_status: "not_run" } }),
    [["vulnerabilities", [2]], "queryNotQueried", "queryNotQueried"]);
});
