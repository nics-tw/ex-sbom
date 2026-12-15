// SPDX-License-Identifier: MIT
// The sidebar: which presentation shows at which width and after the collapse
// button, the button's name, menu placement beside the rail, the rail's language
// menu, and the phone drawer (inert page, closing on a project switch), run
// against a small fake DOM.

import { test } from "node:test";
import assert from "node:assert/strict";
import vm from "node:vm";
import { moduleScript } from "./load-modules.mjs";

const appJs = moduleScript();

function makeApp({ width = 1440, language = "en" } = {}) {
  const elements = new Map();
  const focus = { id: null };
  function makeElement(id = null) {
    const listeners = new Map();
    return {
      id, dataset: {}, style: {}, textContent: "", innerHTML: "", hidden: false, inert: false, attributes: {},
      setAttribute(name, value) { this.attributes[name] = String(value); },
      getAttribute(name) { return this.attributes[name] ?? null; },
      removeAttribute(name) { delete this.attributes[name]; },
      focus() { focus.id = this.id; },
      classList: { add() {}, remove() {}, contains() { return false; }, toggle() {} },
      addEventListener(type, listener) { listeners.set(type, listener); },
      fire(type, event = {}) { return listeners.get(type)?.({ preventDefault() {}, ...event }); },
      querySelector() { return null; },
      querySelectorAll() { return []; },
    };
  }
  const getElementById = id => {
    if (!elements.has(id)) elements.set(id, makeElement(id));
    return elements.get(id);
  };
  const shell = makeElement("shell");
  getElementById("app-sidebar").parentElement = shell;
  // As in the page: the tooltip and the scrim start hidden.
  getElementById("rail-tooltip").hidden = true;
  getElementById("sidebar-scrim").hidden = true;
  const media = new Map();
  const matchMedia = query => {
    if (!media.has(query)) {
      const listeners = [];
      media.set(query, {
        get matches() {
          const max = query.match(/max-width: (\d+)px/);
          const min = query.match(/min-width: (\d+)px/);
          return (!max || view.width <= Number(max[1])) && (!min || view.width >= Number(min[1]));
        },
        addEventListener(type, listener) { listeners.push(listener); },
        listeners,
      });
    }
    return media.get(query);
  };
  const view = { width };
  const docListeners = new Map();
  const sandbox = {
    document: {
      addEventListener(type, listener) { docListeners.set(type, listener); },
      getElementById, createElement: () => makeElement(), body: makeElement(), querySelectorAll: () => [],
    },
    navigator: { language: "en" }, window: {}, console, AbortController, matchMedia, setTimeout,
  };
  vm.createContext(sandbox);
  vm.runInContext(appJs + `
    ;globalThis.__test = { State, Sidebar, i18n, updateState, menuPlacement,
      sidebarPresentation, sidebarToggleLabel, sidebarMenuPlacement, languageMenuHtml };`, sandbox);
  const app = sandbox.__test;
  app.i18n.change(language);
  const resize = w => {
    view.width = w;
    for (const entry of media.values()) entry.listeners.forEach(listener => listener());
  };
  return { ...app, getElementById, focus, shell, resize, docListeners };
}

test("presentation by width and by the button's choice; the button names what it does", () => {
  const { sidebarPresentation, sidebarToggleLabel } = makeApp();
  assert.equal(sidebarPresentation({ phone: false, wide: true, choice: null }), "expanded");
  assert.equal(sidebarPresentation({ phone: false, wide: false, choice: null }), "rail");
  assert.equal(sidebarPresentation({ phone: false, wide: true, choice: "rail" }), "rail");
  assert.equal(sidebarPresentation({ phone: false, wide: false, choice: "expanded" }), "expanded");
  // At phone width the choice does not apply: always the top bar and drawer.
  assert.equal(sidebarPresentation({ phone: true, wide: false, choice: "expanded" }), "drawer");
  assert.equal(sidebarToggleLabel("expanded", false), "sidebarCollapse");
  assert.equal(sidebarToggleLabel("rail", false), "sidebarExpand");
  assert.equal(sidebarToggleLabel("drawer", false), "navOpen");
  assert.equal(sidebarToggleLabel("drawer", true), "navClose");
});

test("a tooltip that is showing follows its control's new name", () => {
  const { Sidebar, getElementById } = makeApp({ width: 1024 });
  for (const id of ["app-sidebar", "rail-tooltip", "project-menu-btn"]) {
    getElementById(id).getBoundingClientRect = () => ({ top: 0, right: 80, height: 40 });
  }
  const item = getElementById("project-menu-btn");
  const tip = getElementById("rail-tooltip");
  item.setAttribute("aria-label", "Project: default");
  Sidebar.showTooltip(item);
  assert.equal(tip.hidden, false);
  assert.equal(tip.textContent, "Project: default");
  // Another project chosen with the keyboard: focus never left the item.
  item.setAttribute("aria-label", "Project: Shop");
  Sidebar.onStateChange();
  assert.equal(tip.textContent, "Project: Shop");
  Sidebar.hideTooltip();
  item.setAttribute("aria-label", "Project: Other");
  Sidebar.onStateChange();
  assert.equal(tip.textContent, "Project: Shop");
});

test("menus open beside the rail item; below the switcher otherwise", () => {
  const { sidebarMenuPlacement, menuPlacement } = makeApp();
  assert.deepEqual({ ...sidebarMenuPlacement("project", "expanded") }, {});
  assert.deepEqual({ ...sidebarMenuPlacement("project", "drawer") }, {});
  const project = sidebarMenuPlacement("project", "rail");
  const language = sidebarMenuPlacement("language", "rail");
  const viewport = { width: 1024, height: 1020 };
  // A9-1024a: item 8–72 × 120–172, menu 240 × 364 at 88, 124.
  assert.equal(JSON.stringify(menuPlacement({ left: 8, right: 72, top: 120, bottom: 172 }, { width: 240, height: 364 }, viewport, project)),
    JSON.stringify({ top: 124, left: 88, maxHeight: 1004 }));
  // A9-1024d: item 952–1004, menu 180 × 90 ending at 1006.
  assert.equal(JSON.stringify(menuPlacement({ left: 8, right: 72, top: 952, bottom: 1004 }, { width: 180, height: 90 }, viewport, language)),
    JSON.stringify({ top: 916, left: 88, maxHeight: 1004 }));
  // Kept inside a short window.
  const short = menuPlacement({ left: 8, right: 72, top: 500, bottom: 552 }, { width: 240, height: 364 }, { width: 1024, height: 600 }, project);
  assert.equal(short.top, 600 - 8 - 364);
});

test("the rail's language menu lists both languages under their own names, the current one checked", () => {
  const { languageMenuHtml } = makeApp();
  const html = languageMenuHtml("zh");
  assert.match(html, /lang="zh-Hant" data-language="zh" aria-checked="true">.*<path/);
  assert.match(html, /lang="en" data-language="en" aria-checked="false">/);
  assert.ok(html.indexOf("正體中文") < html.indexOf("English"));
  assert.equal((html.match(/role="menuitemradio"/g) || []).length, 2);
});

test("the button collapses the expanded column to the rail and back, and renames itself", () => {
  const { Sidebar, getElementById, shell, i18n } = makeApp({ width: 1440, language: "zh" });
  Sidebar.bind();
  const toggle = getElementById("sidebar-toggle");
  assert.equal(toggle.getAttribute("aria-label"), "收合側欄");
  toggle.fire("click");
  assert.equal(shell.dataset.sidebar, "rail");
  assert.equal(toggle.getAttribute("aria-label"), "展開側欄");
  toggle.fire("click");
  assert.equal(shell.dataset.sidebar, "expanded");
  i18n.change("en");
  Sidebar.translate();
  assert.equal(toggle.getAttribute("aria-label"), "Collapse sidebar");
});

test("phone drawer: the page is inert while it is open; Esc, a project switch and a wider window close it", () => {
  const { Sidebar, getElementById, shell, State, updateState, focus, resize, docListeners } = makeApp({ width: 390 });
  Sidebar.bind();
  updateState({ projectID: 1 });
  Sidebar.onStateChange();
  const toggle = getElementById("sidebar-toggle");
  const main = getElementById("main-content");
  assert.equal(toggle.getAttribute("aria-label"), "Open navigation menu");
  toggle.fire("click");
  assert.equal(shell.dataset.drawer, "open");
  assert.equal(main.inert, true);
  assert.equal(getElementById("search-toggle").inert, true);
  assert.equal(getElementById("sidebar-scrim").hidden, false);
  assert.equal(toggle.getAttribute("aria-label"), "Close navigation menu");
  assert.equal(focus.id, "sidebar-toggle");

  docListeners.get("keydown")({ key: "Escape", target: main, preventDefault() {}, defaultPrevented: false });
  assert.equal(shell.dataset.drawer, undefined);
  assert.equal(main.inert, false);
  assert.equal(getElementById("sidebar-scrim").hidden, true);

  // Loading the first project does not count as a switch; another project does.
  toggle.fire("click");
  updateState({ projectID: 1 });
  Sidebar.onStateChange();
  assert.equal(shell.dataset.drawer, "open");
  updateState({ projectID: 2 });
  Sidebar.onStateChange();
  assert.equal(shell.dataset.drawer, undefined);
  assert.equal(State.projectID, 2);

  toggle.fire("click");
  resize(1280);
  assert.equal(shell.dataset.drawer, undefined);
  assert.equal(main.inert, false);
  assert.equal(toggle.getAttribute("aria-label"), "Collapse sidebar");
});

test("phone search button shows the search row and focuses the field", () => {
  const { Sidebar, getElementById, shell, focus } = makeApp({ width: 390 });
  Sidebar.bind();
  const button = getElementById("search-toggle");
  button.fire("click");
  assert.equal(button.getAttribute("aria-expanded"), "true");
  assert.equal(shell.dataset.search, "open");
  assert.equal(focus.id, "search-input");
  button.fire("click");
  assert.equal(button.getAttribute("aria-expanded"), "false");
  assert.equal(shell.dataset.search, undefined);
});
