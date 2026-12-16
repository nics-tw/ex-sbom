// SPDX-License-Identifier: MIT
// Where the component drawer opens: beside the list while the list keeps its
// minimum width, as a sheet where it would not, and never as a modal dialog in
// a view that is not shown.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp({ innerWidth, rootWidth } = {}) {
  const makeElement = () => ({
    dataset: {}, style: {}, setAttribute() {}, getAttribute() { return null; }, addEventListener() {},
    querySelector() { return null; }, querySelectorAll() { return []; }, classList: { add() {}, remove() {}, toggle() {}, contains() { return false; } },
  });
  const sandbox = {
    document: {
      addEventListener() {}, getElementById: () => makeElement(), createElement: makeElement, body: makeElement(), querySelector: () => null, querySelectorAll: () => [],
      ...(rootWidth === undefined ? {} : { documentElement: { clientWidth: rootWidth } }),
    },
    navigator: { language: "en" }, window: {}, console, AbortController, setTimeout() {}, clearTimeout() {},
    ...(innerWidth === undefined ? {} : { innerWidth }),
    getComputedStyle: host => ({ getPropertyValue: name => (name === "--drawer-width" ? host.drawerWidth ?? "" : "") }),
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `;globalThis.__test = { drawerMode };`, sandbox);
  return sandbox.__test;
}

// A host as the script reads it: its width, whether it is rendered, and the drawer column.
const host = (clientWidth, drawerWidth, rendered = true) => ({
  clientWidth, drawerWidth, getClientRects: () => (rendered ? [{}] : []),
});

test("the drawer is beside the list while the list keeps 360px, a sheet below that", () => {
  const { drawerMode } = makeApp();
  // Expanded sidebar at 1100px: 860px for a 500px drawer.
  assert.equal(drawerMode(host(860, "500px")), "beside");
  assert.equal(drawerMode(host(859, "500px")), "sheet");
  // Rail: a 448px drawer.
  assert.equal(drawerMode(host(808, " 448px")), "beside");
  assert.equal(drawerMode(host(807, "448px")), "sheet");
  assert.equal(drawerMode(host(390, "448px")), "sheet");
});

test("a drawer in a view that is not shown is never the sheet; without layout it opens beside the list", () => {
  const { drawerMode } = makeApp();
  assert.equal(drawerMode(host(0, "448px", false)), "hidden");
  assert.equal(drawerMode(host(300, "448px", false)), "hidden");
  assert.equal(drawerMode({}), "beside");
  assert.equal(drawerMode(null), "beside");
});

test("the page's scrollbar does not count: the mode is the same with and without it", () => {
  // A 900px window whose page has a 15px scrollbar: the host is 15px narrower
  // than it would be without one, and still reads as beside.
  const withScrollbar = makeApp({ innerWidth: 900, rootWidth: 885 }).drawerMode;
  const without = makeApp({ innerWidth: 900, rootWidth: 900 }).drawerMode;
  assert.equal(withScrollbar(host(793, "448px")), "beside");
  assert.equal(without(host(808, "448px")), "beside");
  assert.equal(withScrollbar(host(792, "448px")), "sheet");
  assert.equal(without(host(807, "448px")), "sheet");
});

