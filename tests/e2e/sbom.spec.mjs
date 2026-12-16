// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT

import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { promisify } from "node:util";
import { expect, test as base } from "@playwright/test";
import { startServer, useLocalAssets } from "./server.mjs";

const test = base.extend({
  service: async ({}, use, testInfo) => {
    const binary = process.env.EX_SBOM_E2E_BINARY;
    if (!binary) throw new Error("Set EX_SBOM_E2E_BINARY to the compiled Go browser test server.");
    const directory = await mkdtemp(join(tmpdir(), "ex-sbom-e2e-"));
    const dbPath = join(directory, "sbom.duckdb");
    let server;
    let hasBodyFailure = false;
    const service = {
      get url() { return server.url; },
      async restart(options) {
        await server.stop();
        server = await startServer(binary, dbPath, options);
      },
    };
    try {
      server = await startServer(binary, dbPath);
      await use(service);
      hasBodyFailure = testInfo.status !== testInfo.expectedStatus;
    } finally {
      try {
        if (server) {
          if (hasBodyFailure) await testInfo.attach("server.log", { body: server.getLog(), contentType: "text/plain" });
          await server.stop();
        }
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  },
  context: async ({ context }, use) => {
    await useLocalAssets(context);
    await use(context);
  },
});

// A CycloneDX file with these components; without dependencies, every
// component is used directly by the application.
function cyclonedx(name, components, dependencies = [
  { ref: "root", dependsOn: components.map(component => component["bom-ref"]) },
  ...components.map(component => ({ ref: component["bom-ref"], dependsOn: [] })),
]) {
  return {
    name,
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: { component: { type: "application", name: "fixture", "bom-ref": "root" } },
      components,
      dependencies,
    })),
  };
}

function sbom(component, version, purl = `pkg:npm/${component}@${version}`) {
  return cyclonedx(`${component}.json`, [{
    type: "library", name: component, version, "bom-ref": component,
    purl,
  }]);
}

// Chooses an action of the project menu by its visible text.
async function projectMenuAction(page, name) {
  await page.locator("#project-menu-btn").click();
  await page.locator("#project-menu").getByRole("menuitem", { name, exact: true }).click();
}

// At phone width the project switcher, the navigation and the language switch
// sit in the drawer that the top bar's menu button opens.
async function openNavDrawer(page) {
  await page.getByRole("button", { name: /^(Open navigation menu|開啟導覽選單)$/ }).click();
  await expect(page.locator("#project-menu-btn")).toBeVisible();
}

async function closeNavDrawer(page) {
  await page.keyboard.press("Escape");
  await expect(page.locator("#project-menu-btn")).toBeHidden();
}

// In the rail (640–1099px wide) the language switch is a menu.
async function chooseRailLanguage(page, name) {
  await page.locator("#language-menu-btn").click();
  await page.locator("#language-menu").getByRole("menuitemradio", { name, exact: true }).click();
}

// The loaded project, as the breadcrumb shows it once the project has loaded.
function loadedProject(page) {
  return page.locator("#breadcrumb .breadcrumb-project");
}

async function createProject(page, name) {
  await projectMenuAction(page, /^(New project|新增專案)$/);
  await page.locator("#project-name-input").fill(name);
  const created = page.waitForResponse(response => new URL(response.url()).pathname === "/projects" &&
    response.request().method() === "POST");
  await page.locator("#project-name-submit").click();
  const id = (await (await created).json()).data.project_id;
  await expect(page.locator("#project-name-dialog")).toBeHidden();
  await expect(loadedProject(page)).toHaveText(name);
  return String(id);
}

async function selectProject(page, id, name) {
  await page.locator("#project-menu-btn").click();
  await page.locator(`#project-menu [data-project-id="${id}"]`).click();
  await expect(page.locator("#project-menu-btn-text")).toHaveText(name);
  await expect(loadedProject(page)).toHaveText(name);
}

async function openPreview(page, file, components = 1) {
  // 「匯入 SBOM」 sits in the version history card.
  await showHistory(page);
  await page.locator("#select-sbom-btn").click();
  await page.locator("#sbom-file-input").setInputFiles(file);
  await page.locator("#sbom-modal-preview-btn").click();
  const preview = page.locator("#sbom-preview-summary");
  await expect(preview).toContainText(new RegExp(`(?:元件數量|Components?)[:：]?\\s*${components}\\b`, "i"));
}

async function savePreview(page, version) {
  await page.locator("#sbom-version-input").fill(version);
  await page.locator("#sbom-modal-commit-btn").click();
  await expect(page.locator("#sbom-modal")).toBeHidden();
  // The saved version opens in its own tab; the version history behind its tab
  // reloads with the new row.
  const tab = page.getByRole("tab", { name: version, exact: true });
  await expect(tab).toHaveAttribute("aria-selected", "true");
  await expect(tab).toBeFocused();
  await expect(page.locator("#version-history-list .history-version").filter({ hasText: exactText(version) })).toHaveCount(1);
}

// Selects the fixed version history tab of the analysis view.
async function showHistory(page) {
  await page.locator("#history-tab").click();
  await expect(page.locator("#history-tab")).toHaveAttribute("aria-selected", "true");
}

function exactText(text) {
  const escaped = text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp("^" + escaped + "$");
}

async function upload(page, file, version) {
  await openPreview(page, file);
  await savePreview(page, version);
}

function versionRow(page, version) {
  return page.locator("#version-history-list tr").filter({
    has: page.getByRole("cell", { name: version, exact: true }),
  });
}

// Chooses an action of a version row's 「⋯」 menu by its visible text.
async function rowMenuAction(page, version, name) {
  await versionRow(page, version).locator(".version-menu-btn").click();
  await page.getByRole("menu").getByRole("menuitem", { name, exact: true }).click();
}

test("upload dialog keeps keyboard focus and returns it when dismissed", async ({ page, service, browserName }) => {
  await page.goto(service.url);
  const trigger = page.locator("#select-sbom-btn");
  // 「匯入 SBOM」 stays disabled until the version list has loaded; focus it once it can act.
  await expect(trigger).toBeEnabled();
  await trigger.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  await expect(dialog).toHaveAccessibleName(/Select SBOM file|選擇 SBOM 檔案/);
  await expect(page.locator("#sbom-pick-file-btn")).toBeFocused();
  const tabKey = browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
  await page.keyboard.press(tabKey);
  await expect(page.locator("#sbom-modal-cancel")).toBeFocused();
  await page.keyboard.press(`Shift+${tabKey}`);
  await expect(page.locator("#sbom-pick-file-btn")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  await page.keyboard.press("Enter");
  await page.locator("#sbom-file-input").setInputFiles(sbom("keyboard-fixture", "1.0.0"));
  await page.locator("#sbom-modal-preview-btn").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#sbom-version-input")).toBeFocused();
  await expect(page.locator("#sbom-version-input")).toHaveAccessibleName("Version name");
  const previewComponent = page.locator("#sbom-preview-summary").getByRole("button", { name: /keyboard-fixture/ });
  await previewComponent.focus();
  await page.keyboard.press("Enter");
  const componentDialog = page.getByRole("dialog", { name: /Component details.*keyboard-fixture/i });
  await expect(componentDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(componentDialog).toBeHidden();
  await expect(previewComponent).toBeFocused();
  await page.locator("#sbom-modal-back-btn").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#sbom-pick-file-btn")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
});

test("keeps long upload filenames readable with enlarged text", async ({ page, service }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto(service.url);
  await page.addStyleTag({ content: "#sbom-filename-display { font-size: 28px; }" });
  const payload = {
    ...sbom("fixture-library", "1.0.0"),
    name: "合成資料-sbom-components-2026-11-23-release.json",
  };
  const dialog = page.locator("#sbom-modal");
  const filename = dialog.locator("#sbom-filename-display");

  for (const language of ["en", "zh"]) {
    await openNavDrawer(page);
    await page.locator("#lang-" + language).click();
    await closeNavDrawer(page);
    await page.locator("#select-sbom-btn").click();
    await page.locator("#sbom-file-input").setInputFiles(payload);
    await expect(filename).toBeVisible();
    await expect(filename).toHaveText(payload.name);
    const clipped = await filename.evaluate(el => el.scrollWidth > el.clientWidth);
    expect(clipped, language + " filename must fit across wrapped lines").toBe(false);
    await page.locator("#sbom-modal-preview-btn").focus();
    await page.keyboard.press("Enter");
    await expect(page.locator("#sbom-version-input")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(dialog).toBeHidden();
  }
});

test("@smoke creates a project, uploads and previews an SBOM, saves it and downloads it after reload", async ({ page, service }) => {
  await page.goto(service.url);
  const project = await createProject(page, "Browser fixture");
  await upload(page, sbom("fixture-library", "1.0.0"), "First release");
  await page.reload();
  await selectProject(page, project, "Browser fixture");
  const openVersion = versionRow(page, "First release").locator(".version-load-btn");
  await openVersion.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("tab", { name: "First release", exact: true })).toBeFocused();
  const reportButton = page.getByRole("button", { name: "Download PDF Report" });
  const reportStatus = page.locator("#tab-content").getByRole("status");
  await page.route("**/report?*", route => route.fulfill({ status: 500 }), { times: 1 });
  await reportButton.focus();
  await page.keyboard.press("Enter");
  await expect(reportStatus).toHaveText(/Could not create (?:the )?PDF report/i);
  await expect(reportButton).toBeEnabled();
  await expect(reportButton).toBeFocused();
  await page.locator("#lang-zh").click();
  await expect(reportStatus).toHaveText("無法產製 PDF 報告，請再試一次。");
  await page.locator("#lang-en").click();
  await reportButton.focus();

  const downloadEvent = page.waitForEvent("download");
  await page.keyboard.press("Enter");
  const download = await downloadEvent;
  expect(download.suggestedFilename()).toMatch(/^First release.*\.pdf$/i);
  await expect(reportStatus).toContainText(download.suggestedFilename());
  await expect(reportStatus).toContainText(/browser.*downloads/i);
  await page.locator("#search-input").fill("fixture-library");
  await expect(page.locator("#search-status")).toContainText(/Search results/);
  await page.locator("#lang-zh").click();
  await expect(page.locator("#search-status")).toContainText("搜尋結果");
  await expect(reportStatus).toContainText("請在瀏覽器的下載清單查找");
  await expect(reportStatus).toContainText(download.suggestedFilename());
  await showHistory(page);
  await expect(versionRow(page, "First release").locator(".version-load-btn")).toHaveAccessibleName("查看「First release」的元件");
  await page.locator("#search-clear-btn").focus();
  await page.keyboard.press("Space");
  await expect(page.locator("#search-input")).toBeFocused();
  const handle = await open(await download.path(), "r");
  try {
    const result = await handle.read(Buffer.alloc(5));
    expect(result.buffer.toString()).toBe("%PDF-");
  } finally {
    await handle.close();
  }
});

test("searches, compares, renames and deletes versions across windows and a service restart", async ({ page, context, service, browserName }) => {
  await page.goto(service.url);
  const project = await createProject(page, "Two releases");
  await upload(page, sbom("fixture-library", "1.0.0"), "Before");
  await upload(page, sbom("fixture-library", "2.0.0"), "After");

  await page.locator("#search-input").fill("fixture-library");
  const searchResult = page.locator("#search-results").getByRole("button", { name: /fixture-library.*After/ });
  await expect(searchResult).toBeVisible();
  await searchResult.focus();
  await page.keyboard.press("Enter");
  const componentDialog = page.getByRole("dialog", { name: /Component details.*fixture-library/i });
  await expect(componentDialog).toBeVisible();
  await expect(componentDialog.getByRole("button", { name: "Close" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(componentDialog).toBeHidden();
  await expect(searchResult).toBeFocused();
  await page.locator("#main-tab-diff").click();
  // Leaving the search area closes the floating results but keeps the query.
  await expect(searchResult).toBeHidden();
  await expect(page.locator("#search-input")).toHaveValue("fixture-library");
  await page.locator("#search-input").focus();
  await expect(searchResult).toBeVisible();
  await page.locator("#panel-diff").click({ position: { x: 5, y: 5 } });
  await expect(searchResult).toBeHidden();
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("After");
  await page.locator("#diff-compare-btn").click();
  await expect(page.locator("#diff-table")).toContainText("fixture-library");
  const comparison = page.getByRole("region", { name: "Version comparison: Before → After" });
  await expect(comparison.getByRole("columnheader", { name: "Component" })).toBeVisible();
  await expect(comparison.getByRole("columnheader", { name: "Max CVSS" })).toBeVisible();
  const newVersion = comparison.getByRole("button", { name: /2\.0\.0.*fixture-library.*After/ });
  await newVersion.focus();
  await page.keyboard.press("Space");
  await expect(componentDialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(newVersion).toBeFocused();

  const second = await context.newPage();
  await second.goto(service.url);
  await selectProject(second, project, "Two releases");
  await second.route("**/sboms/After/topology", async route => {
    const response = await route.fetch();
    const json = await response.json();
    const level = json.data.find(entry => entry.components.some(component => component.includes("fixture-library")));
    for (let i = 1; i <= 10; i++) level.components.push(`extra-component-${i}`);
    await route.fulfill({ response, json });
  });
  await versionRow(second, "After").locator(".version-load-btn").click();
  await expect(second.locator("#tab-content")).toContainText("fixture-library");
  const topologyLevel = second.locator("#tab-content button[aria-controls^='topology-level-']").first();
  await expect(topologyLevel).toHaveAttribute("aria-expanded", "true");
  await topologyLevel.focus();
  await second.keyboard.press("Space");
  await expect(topologyLevel).toHaveAttribute("aria-expanded", "false");
  await second.keyboard.press("Enter");
  const showAll = second.locator("#tab-content").getByRole("button", { name: /Show all 11 components/ });
  const extraComponent = second.getByRole("button", { name: "extra-component-10", exact: true });
  await expect(showAll).toHaveAttribute("aria-expanded", "false");
  await expect(extraComponent).toBeHidden();
  await showAll.focus();
  await second.keyboard.press("Enter");
  const showLess = second.locator("#tab-content").getByRole("button", { name: /Show less/ });
  await expect(showLess).toHaveAttribute("aria-expanded", "true");
  // Expanding moves focus to the first revealed component; the toggle follows the revealed rows.
  await expect(extraComponent).toBeFocused();
  await second.keyboard.press(browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab");
  await expect(showLess).toBeFocused();
  await second.keyboard.press("Space");
  await expect(extraComponent).toBeHidden();
  await expect(showAll).toBeFocused();
  const topologyComponent = second.locator("#tab-content").getByRole("button", { name: /fixture-library/ });
  await topologyComponent.focus();
  await second.keyboard.press("Enter");
  await expect(second.getByRole("dialog", { name: /Component details.*fixture-library/i })).toBeVisible();
  await second.keyboard.press("Escape");
  await expect(topologyComponent).toBeFocused();
  await showHistory(second);
  await rowMenuAction(second, "After", "Rename");
  await second.locator("#version-rename-input").fill("Renamed");
  await second.locator("#version-rename-submit").click();
  await expect(versionRow(second, "Renamed")).toBeVisible();
  await second.close();
  await page.reload();
  await selectProject(page, project, "Two releases");
  await expect(versionRow(page, "Renamed")).toBeVisible();
  await expect(versionRow(page, "After")).toHaveCount(0);

  await service.restart();
  await page.goto(service.url);
  await selectProject(page, project, "Two releases");
  await expect(versionRow(page, "Renamed")).toBeVisible();
  await rowMenuAction(page, "Renamed", "Delete");
  await page.locator("#version-delete-cancel").click();
  await expect(page.locator("#version-delete-dialog")).toBeHidden();
  await expect(versionRow(page, "Renamed")).toBeVisible();
  await rowMenuAction(page, "Renamed", "Delete");
  await page.locator("#version-delete-submit").click();
  await expect(versionRow(page, "Renamed")).toHaveCount(0);
  await page.reload();
  await selectProject(page, project, "Two releases");
  await expect(versionRow(page, "Before")).toBeVisible();
  await expect(versionRow(page, "Renamed")).toHaveCount(0);
  await projectMenuAction(page, "Rename project");
  await page.locator("#project-name-input").fill("Renamed project");
  await page.locator("#project-name-submit").click();
  await expect(loadedProject(page)).toHaveText("Renamed project");
  await projectMenuAction(page, "Delete project");
  await page.locator("#project-delete-cancel").click();
  await expect(page.locator("#project-delete-dialog")).toBeHidden();
  await expect(loadedProject(page)).toHaveText("Renamed project");
  await expect(versionRow(page, "Before")).toBeVisible();
  await projectMenuAction(page, "Delete project");
  await page.locator("#project-delete-submit").click();
  await expect(loadedProject(page)).toHaveText("default");
  await page.locator("#project-menu-btn").click();
  await expect(page.locator("#project-menu").getByRole("menuitemradio", { name: "Renamed project" })).toHaveCount(0);
  await page.keyboard.press("Escape");
  await page.close();
});

test("translates a search error and keeps topology controls when changing language", async ({ page, service }) => {
  await page.goto(service.url);
  const componentName = "language-fixture";
  await createProject(page, "Language fixtures");
  await upload(page, sbom(componentName, "1.0.0"), "First release");
  await showHistory(page);
  await versionRow(page, "First release").locator(".version-load-btn").click();
  const level = page.locator("#active-topology button[aria-controls^='topology-level-']").first();
  await expect(level).toBeVisible();
  const original = await level.elementHandle();
  await level.click();
  await expect(level).toHaveAttribute("aria-expanded", "false");

  await page.route("**/search?*", route => route.fulfill({ status: 500 }));
  await page.locator("#search-input").fill(componentName);
  const status = page.locator("#search-status");
  await expect(status).toHaveText("Could not complete the search. Please try again.");
  await page.locator("#lang-zh").click();
  await expect(status).toHaveText("無法完成搜尋，請再試一次。");
  await expect(level).toContainText("直接使用之元件");
  await expect(level).toHaveAttribute("aria-expanded", "false");
  expect(await original.evaluate(node => node.isConnected)).toBe(true);
  await page.locator("#search-clear-btn").click();
  await page.locator("#lang-en").click();
  await expect(status).toBeEmpty();
});

test("cancels the previous project request and keeps the latest project selected", async ({ page, service }) => {
  await page.goto(service.url);
  const first = await createProject(page, "First project");
  await upload(page, sbom("first-library", "1.0.0"), "First version");
  const second = await createProject(page, "Second project");
  await upload(page, sbom("second-library", "1.0.0"), "Second version");
  let releaseFirst;
  let holdFirst;
  const release = new Promise(resolve => { releaseFirst = resolve; });
  const held = new Promise(resolve => { holdFirst = resolve; });
  await page.route(`**/projects/${first}`, async route => {
    const original = await route.fetch();
    holdFirst();
    await release;
    await route.fulfill({ response: original });
  }, { times: 1 });
  try {
    await page.locator("#project-menu-btn").click();
    await page.locator(`#project-menu [data-project-id="${first}"]`).click();
    await held;
    const cancelled = page.waitForEvent("requestfailed", {
      predicate: request => request.url().endsWith(`/projects/${first}`),
    });
    await page.locator("#project-menu-btn").click();
    await page.locator(`#project-menu [data-project-id="${second}"]`).click();
    expect((await cancelled).failure()?.errorText).toMatch(/aborted|cancelled/i);
    releaseFirst();
    await expect(versionRow(page, "Second version")).toBeVisible();
    await expect(page.locator("#project-menu-btn-text")).toHaveText("Second project");
    await expect(loadedProject(page)).toHaveText("Second project");
    await expect(versionRow(page, "Second version")).toBeVisible();
    await expect(versionRow(page, "First version")).toHaveCount(0);
  } finally {
    releaseFirst();
  }
});

test("keeps the latest version visible during slow topology requests", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Version switching");
  await upload(page, sbom("earlier-library", "1.0.0"), "Earlier");
  await upload(page, sbom("later-library", "1.0.0"), "Later");
  const content = page.locator("#tab-content");
  await expect(content).toContainText("later-library");
  let allowEarlier;
  const blocked = new Promise(resolve => { allowEarlier = resolve; });
  let didStart;
  const requested = new Promise(resolve => { didStart = resolve; });
  let sentEarlier;
  const routeDone = new Promise(resolve => { sentEarlier = resolve; });
  const earlierResponse = page.waitForEvent("requestfailed", {
    predicate: request => new URL(request.url()).pathname.endsWith("/sboms/Earlier/topology"),
  });
  await page.route("**/sboms/Earlier/topology", async route => {
    didStart();
    try {
      await blocked;
      await route.continue();
    } finally {
      sentEarlier();
    }
  }, { times: 1 });
  try {
    await page.locator('#file-tabs [data-version="Earlier"] .sbom-tab-label').focus();
    await page.keyboard.press('Enter');
    await requested;
    await page.locator('#file-tabs [data-version="Later"] .sbom-tab-label').focus();
    await page.keyboard.press('Space');
    await expect(content).toContainText("later-library");
    expect((await earlierResponse).failure()?.errorText).toMatch(/aborted|cancelled/i);
    allowEarlier();
    await routeDone;
    await expect(page.locator("#file-tabs .tab-active")).toHaveText("Later");
    await expect(content).not.toContainText("earlier-library");
  } finally {
    allowEarlier();
  }
});

test("shows upload errors and rejects missing resources and oversized uploads without writing another version", async ({ page, request, service }) => {
  await page.goto(service.url);
  const project = await createProject(page, "Negative cases");
  await upload(page, sbom("fixture-library", "1.0.0"), "Preserved");

  await showHistory(page);
  await page.locator("#select-sbom-btn").click();
  await page.locator("#sbom-file-input").setInputFiles({
    name: "broken.json", mimeType: "application/json", buffer: Buffer.from("{"),
  });
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(page.locator("#sbom-modal-step1-error")).toBeVisible();
  await page.locator("#sbom-modal-cancel").click();

  const preview = `${service.url}/projects/${project}/sboms/preview`;
  const large = await request.post(preview, {
    multipart: { file: { name: "large.json", mimeType: "application/json", buffer: Buffer.alloc(50 * 1024 * 1024 + 1, 32) } },
  });
  expect(large.status()).toBe(413);
  const missing = await request.get(`${service.url}/projects/${project}/sboms/absent/topology`);
  expect(missing.status()).toBe(404);
  await page.reload();
  await selectProject(page, project, "Negative cases");
  await expect(versionRow(page, "Preserved")).toBeVisible();
  await expect(page.locator("#version-history-list tbody tr")).toHaveCount(1);
});

test("binds preview to its project and leaves persisted versions intact on scan failure", async ({ request, service }) => {
  async function addProject(name) {
    const response = await request.post(`${service.url}/projects`, { data: { name } });
    expect(response.status()).toBe(201);
    return (await response.json()).data.project_id;
  }
  const source = await addProject("Source");
  const other = await addProject("Other");
  const table = id => `${service.url}/projects/${id}/sboms`;
  const file = sbom("fixture-library", "1.0.0");
  const accepted = await request.post(`${table(source)}/preview`, { multipart: { file } });
  expect(accepted.status()).toBe(200);
  const { data: parsed } = await accepted.json();
  const reportSource = parsed.bom_result.report_source;
  expect(reportSource).toMatchObject({
    filename: file.name,
    sha256: createHash("sha256").update(file.buffer).digest("hex"),
    query_status: "completed",
  });
  const record = { ...parsed, version: "Recorded" };
  const mismatched = await request.post(table(other), { data: record });
  expect(mismatched.status()).toBe(400);
  expect(await mismatched.text()).toContain("invalid preview token");
  const checksumMismatch = await request.post(table(source), {
    data: { ...record, bom_result: { ...record.bom_result, Components: ["different-component"] } },
  });
  expect(checksumMismatch.status()).toBe(400);
  const tamperedSource = await request.post(table(source), {
    data: {
      ...record,
      bom_result: { ...record.bom_result, report_source: { ...reportSource, sha256: "0".repeat(64) } },
    },
  });
  expect(tamperedSource.status()).toBe(400);
  expect(await tamperedSource.text()).toContain("invalid preview token");
  const saved = await request.post(table(source), { data: record });
  expect(saved.status()).toBe(200);
  const duplicate = await request.post(`${table(source)}/preview`, { multipart: { file } });
  expect(duplicate.status()).toBe(200);
  const { data: repeated } = await duplicate.json();
  expect(repeated.sha256).toBe(parsed.sha256);
  expect(repeated.existing_version).toBe("Recorded");

  await service.restart({ failScan: true });
  const failed = await request.post(`${table(source)}/preview`, {
    multipart: { file: sbom("fixture-library", "2.0.0") },
  });
  expect(failed.status()).toBe(502);
  const versions = await request.get(`${service.url}/projects/${source}/versions`);
  expect(versions.status()).toBe(200);
  expect((await versions.json()).data.map(version => version.version)).toEqual(["Recorded"]);
  const otherVersions = await request.get(`${service.url}/projects/${other}/versions`);
  expect(otherVersions.status()).toBe(200);
  expect((await otherVersions.json()).data ?? []).toEqual([]);
});

test("preserves a chosen interface language across navigation and reload", async ({ page, service }) => {
  await page.goto(service.url);
  const html = page.locator("html");
  await expect(html).toHaveAttribute("lang", "en");
  await page.locator("#lang-zh").click();
  // The old tutorial address is another page that leads back to this one.
  await page.goto(new URL("/tutorial", service.url).href);
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await expect(html).toHaveAttribute("lang", "zh-Hant");
  await page.reload();
  await expect(html).toHaveAttribute("lang", "zh-Hant");
  await expect(page.locator("#lang-zh")).toHaveAttribute("aria-pressed", "true");
  await page.locator("#lang-en").click();
  await page.locator("#main-tab-analysis").click();
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await expect(html).toHaveAttribute("lang", "en");
  await page.goto(new URL("/tutorial", service.url).href);
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(html).toHaveAttribute("lang", "en");
});

test("provides bilingual landmarks, field names, and keyboard skip links", async ({ page, service, browserName }) => {
  await page.goto(service.url);
  const main = page.getByRole("main");
  const skipLink = page.getByRole("link", { name: "Skip to main content" });

  await expect(page.getByRole("navigation", { name: "Site navigation" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Project: default", exact: true })).toHaveAttribute("aria-haspopup", "menu");
  await expect(page.getByRole("searchbox", { name: "Search components or CVEs" })).toBeVisible();

  await page.keyboard.press(browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab");
  await expect(skipLink).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(main).toBeFocused();
  // The jump adds no entry to the history: Back from the tutorial opened next
  // returns to this view at once.
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await openTutorial(page);
  await page.goBack();
  await expect(page.locator("#panel-tutorial")).toBeHidden();
  await expect(page.locator("#panel-analysis")).toBeVisible();

  await page.getByRole("button", { name: "正體中文" }).click();
  await expect(page.getByRole("searchbox", { name: "搜尋元件或 CVE" })).toBeVisible();
  const switcher = page.getByRole("button", { name: "專案：default", exact: true });
  await expect(switcher).toBeVisible();
  await projectMenuAction(page, "新增專案");
  await expect(page.getByRole("dialog", { name: "新增專案" }).getByRole("textbox", { name: "專案名稱", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(switcher).toBeFocused();
  await page.getByRole("link", { name: "操作教學" }).click();
  await expect(main.getByRole("heading", { level: 2, name: "ex-sbom 操作教學" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "網站導覽" })).toBeVisible();

  // The skip link also leads into the tutorial view (opened from its address).
  await page.reload();
  await expect(main.getByRole("heading", { level: 2, name: "ex-sbom 操作教學" })).toBeVisible();
  await page.keyboard.press(browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab");
  await expect(page.getByRole("link", { name: "跳至主要內容" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(main).toBeFocused();
});

test("keeps selected version visible and Chinese open label in its accessible name", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Selected versions");
  await upload(page, sbom("selection-fixture", "1.0.0"), "Before");
  await upload(page, sbom("selection-fixture", "2.0.0"), "After");
  await showHistory(page);
  await versionRow(page, "Before").locator(".version-load-btn").click();
  await showHistory(page);
  await versionRow(page, "After").locator(".version-load-btn").click();
  const before = page.getByRole("tab", { name: "Before", exact: true });
  const after = page.getByRole("tab", { name: "After", exact: true });
  await expect(after).toHaveAttribute("aria-selected", "true");
  await expect(before).toHaveAttribute("aria-selected", "false");
  await expect(after).toHaveCSS("font-weight", "700");
  await expect(before).toHaveCSS("font-weight", "500");
  await page.locator("#lang-zh").click();
  await showHistory(page);
  const open = versionRow(page, "Before").locator(".version-load-btn");
  await expect(open).toHaveText("查看元件");
  await expect(open).toHaveAccessibleName("查看「Before」的元件");
});

test("preserves the comparison filter and horizontal scroll when translating", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Comparison state");
  await upload(page, sbom("diff-fixture", "1.0.0"), "Before");
  await upload(page, sbom("diff-fixture", "2.0.0"), "After");
  await page.locator("#main-tab-diff").click();
  await page.addStyleTag({ content: "#diff-table [role=region]{width:160px;overflow-x:auto} #diff-table table{min-width:600px}" });
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("After");
  await page.locator("#diff-compare-btn").click();
  const region = page.locator("#diff-table [role=region]");
  await expect(region).toBeVisible();
  const scroll = await region.evaluate(el => { el.scrollLeft = 90; return el.scrollLeft; });
  expect(scroll).toBeGreaterThan(0);
  await page.locator("#lang-zh").click();
  expect(await region.evaluate(el => el.scrollLeft)).toBe(scroll);
  // The radios are drawn by their labels; a pointer chooses through the label.
  await page.getByRole("radio", { name: "變更 (1 項)" }).locator("..").click();
  await expect(page.getByRole("radio", { name: "變更 (1 項)" })).toBeChecked();
  await expect.poll(() => region.evaluate(el => el.scrollLeft)).toBe(scroll);
  await page.locator("#lang-en").click();
  await expect(page.getByRole("radio", { name: "Changed (1)" })).toBeChecked();
  await expect.poll(() => region.evaluate(el => el.scrollLeft)).toBe(scroll);
});

test("downloads verified remediation findings after storing and reopening an SBOM", async ({ page, service }, testInfo) => {
  await service.restart({ historicalLEV: "0.37" });
  await page.goto(service.url);
  const project = await createProject(page, "Remediation fixture");
  const [preview] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/sboms/preview")),
    openPreview(page, sbom("fixture-remediation", "1.0.0")),
  ]);
  const { bom_result: previewBOM, remediation_by_component } = (await preview.json()).data;
  const assessment = remediation_by_component["fixture-remediation"];
  expect(assessment).toMatchObject({
    priority: "urgent", installed_version: "1.0.0", upgrade: "1.3.1", kev_status: "listed",
    driver_id: "CVE-2025-99999", residual_kev: [], covered: 3, total: 3,
  });
  const previewComponent = page.locator("#sbom-preview-summary").getByRole("button", { name: "fixture-remediation" });
  await page.setViewportSize({ width: 640, height: 900 });
  await page.addStyleTag({ content: "html { zoom: 2; }" });
  await previewComponent.focus();
  await page.keyboard.press("Enter");
  const advice = page.getByRole("region", { name: "Update immediately", exact: true });
  await expect(advice).toContainText("1.0.0 → 1.3.1");
  await expect(advice).toContainText("3/3");
  await expect(advice).toContainText("CVE-2025-99997");
  await expect(advice.getByRole("heading", { name: "How to confirm the fix" })).toBeVisible();
  expect(await advice.evaluate(el => el.scrollWidth <= el.clientWidth + 1)).toBe(true);
  await page.keyboard.press("Escape");
  await expect(previewComponent).toBeFocused();
  await savePreview(page, "Repair exercise");
  expect(previewBOM.report_source.lev_archive_status).toBe("configured");
  const findings = previewBOM.ComponentInfo["fixture-remediation"].vulns;
  const finding = findings.find(vuln => vuln.id === "CVE-2025-99999");
  expect(finding).toMatchObject({
    lev: "0.37",
    lev_method: "nist-cswp41-eq10-v1",
    lev_cve: "CVE-2025-99999",
    kev: "listed",
  });
  expect(findings.find(vuln => vuln.id === "CVE-2025-99998")).toMatchObject({ kev: "unlisted" });
  expect(finding.lev_first).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  expect(finding.lev_as_of).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  await service.restart({ historicalLEV: "0.41" });
  await page.goto(service.url);
  await selectProject(page, project, "Remediation fixture");
  const [updatedPreview] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/sboms/preview")),
    upload(page, sbom("fixture-remediation", "1.3.0"), "Repair after archive refresh"),
  ]);
  const latest = (await updatedPreview.json()).data;
  const updated = latest.bom_result.ComponentInfo["fixture-remediation"];
  expect(updated.vulns.find(vuln => vuln.id === finding.id).lev).toBe("0.41");
  expect(latest.remediation_by_component["fixture-remediation"]).toMatchObject({
    installed_version: "1.3.0", upgrade: "1.3.1", covered: 1, total: 1, residual_kev: [],
  });
  await showHistory(page);
  await versionRow(page, "Repair exercise").locator(".version-load-btn").click();
  const component = await page.request.get(
    new URL(`/projects/${project}/sboms/Repair%20exercise/topology/component?component=fixture-remediation`, service.url).href,
  );
  expect(component.ok()).toBe(true);
  const saved = (await component.json()).data;
  expect(saved.remediation).toEqual(assessment);
  expect(saved.lev_archive_status).toBe("configured");
  expect(saved.vulns.find(vuln => vuln.id === finding.id)).toMatchObject({
    lev: "0.37", lev_first: finding.lev_first, lev_as_of: finding.lev_as_of,
  });
  expect(saved.vulns.find(vuln => vuln.id === "CVE-2025-99998")).toMatchObject({ kev: "unlisted" });
  for (const [lang, button] of [["en", "Download PDF Report"], ["zh", "下載 PDF 報告"]]) {
    await chooseRailLanguage(page, lang === "en" ? "English" : "正體中文");
    const savedComponent = page.locator("#active-topology").getByRole("button", { name: "fixture-remediation" });
    await savedComponent.focus();
    await page.keyboard.press("Enter");
    const savedAdvice = page.getByRole("region", { name: lang === "en" ? "Update immediately" : "立即更新", exact: true });
    await expect(savedAdvice).toContainText("1.0.0 → 1.3.1");
    await expect(savedAdvice).toContainText("3/3");
    await expect(savedAdvice).toContainText("CVE-2025-99997");
    await page.keyboard.press("Escape");
    await expect(savedComponent).toBeFocused();
    const [download, response] = await Promise.all([
      page.waitForEvent("download"),
      page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/report")),
      page.getByRole("button", { name: button, exact: true }).click(),
    ]);
    expect(response.status()).toBe(200);
    expect(response.headers()["content-type"]).toContain("application/pdf");
    expect(download.suggestedFilename()).toMatch(/^Repair exercise.*\.pdf$/i);
    const output = testInfo.outputPath(`remediation-${lang}.pdf`);
    await download.saveAs(output);
    const handle = await open(output, "r");
    try {
      expect((await handle.read(Buffer.alloc(5))).buffer.toString()).toBe("%PDF-");
    } finally {
      await handle.close();
    }
    let content;
    try {
      ({ stdout: content } = await promisify(execFile)("pdftotext", ["-raw", "-eol", "unix", "-enc", "UTF-8", output, "-"]));
    } catch (error) {
      if (error.code !== "ENOENT" || process.env.CI) throw error;
      testInfo.annotations.push({ type: "PDF text check", description: "Install Poppler to verify stored LEV values" });
      continue;
    }
    content = content.replaceAll("\u200b", "");
    const continuous = content.replace(/\s+/g, " ");
    expect(continuous).toContain(lang === "en" ? "Update immediately" : "立即更新");
    const [summaryPage, rankingPage] = content.split("\f");
    const detailPage = content.split("\f").find((pdfPage) => /^1\. fixture-remediation 1\.0\.0$/m.test(pdfPage));
    expect(detailPage).toBeDefined();
    expect(detailPage.replace(/\s+/g, " ")).toMatch(/(?:Target version Expected fixes|建議升級版本 預計修補) npm ·(?: fixture-remediation)? 1\.0\.0 1\.3\.1/);
    const summary = summaryPage.replace(/\s+/g, " ");
    expect(summary).toMatch(lang === "en" ? /Remediation tasks 1\b/ : /修補工作項數 1\b/);
    expect(summary).toMatch(lang === "en" ? /Findings expected to be addressed\b.*\b3\s*\/\s*3\b/ : /建議版本預計涵蓋的弱點紀錄.*3\s*\/\s*3/);
    expect(summary).not.toMatch(/If only action 1 is completed|若本輪只完成第 1 項/);
    const ranking = rankingPage.replace(/\s+/g, " ");
    expect(ranking).toContain(lang === "en" ? "Ranking factors" : "排序依據");
    expect(ranking).toMatch(/fixture-remediation 1\.3\.1 (?:All 3 findings|全部 3 筆)/);
    expect(ranking).toMatch(/1\.0\.0/);
    expect(ranking).toMatch(/EPSS[:：].*CVSS[:：].*LEV[:：]/);
    expect(continuous).not.toMatch(/KEV findings without confirmed coverage|未確認涵蓋的 KEV 弱點/);
    expect(content).toMatch(/^1\. fixture-remediation 1\.0\.0$/m);
    const findingHeading = /^CVE-2025-99999[^\n]*$/m;
    expect(content).toMatch(findingHeading);
    const findingText = content.split(findingHeading)[1].split(/^\d+\. /m)[0];
    expect(findingText).toMatch(/\bLEV\s*\|\s*37% · nist-cswp41-eq10-v1/);
    expect(content).not.toMatch(/\bLEV\s*\|\s*41%/);
  }
});

test("formats Go advisory candidates in preview, saved details and PDF", async ({ page, service }, testInfo) => {
  await page.goto(service.url);
  const project = await createProject(page, "Go candidate fixture");
  const component = "example.com/widget";
  const file = { ...sbom(component, "v1.2.3", `pkg:golang/${component}@v1.2.3`), name: "go-candidate.json" };
  const [preview] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/sboms/preview")),
    openPreview(page, file),
  ]);
  const assessment = (await preview.json()).data.remediation_by_component[component];
  expect(assessment).toMatchObject({ kev_status: "unlisted" });
  expect(assessment.upgrade).toBeFalsy();
  const previewComponent = page.locator("#sbom-preview-summary").getByRole("button", { name: component });
  await previewComponent.click();
  const details = page.locator("#component-modal-content");
  const advice = details.getByRole("region").filter({ has: page.getByRole("heading", { name: "Upgrade to test" }) });
  await expect(advice).toContainText("No verified version");
  await expect(advice).toContainText("Not listed in CISA KEV");
  await expect(advice).not.toContainText("v1.2.4");
  await expect(details).toContainText("v1.2.4");
  await page.keyboard.press("Escape");
  await page.locator("#sbom-version-input").fill("Go release");
  await page.locator("#sbom-modal-commit-btn").click();
  await expect(page.locator("#sbom-modal")).toBeHidden();

  await service.restart();
  await page.goto(service.url);
  await selectProject(page, project, "Go candidate fixture");
  await versionRow(page, "Go release").locator(".version-load-btn").click();
  await page.locator("#active-topology").getByRole("button", { name: component }).click();
  // Inside a version tab the same details open in the drawer beside the list.
  const savedDetails = page.locator("#component-drawer-content");
  const savedAdvice = savedDetails.getByRole("region").filter({ has: page.getByRole("heading", { name: "Upgrade to test" }) });
  await expect(savedAdvice).toContainText("No verified version");
  await expect(savedAdvice).not.toContainText("v1.2.4");
  await expect(savedDetails).toContainText("v1.2.4");
  await page.keyboard.press("Escape");
  const response = await page.request.get(new URL(`/projects/${project}/sboms/Go%20release/topology/component?component=${encodeURIComponent(component)}`, service.url).href);
  expect(response.ok()).toBe(true);
  const { data } = await response.json();
  expect(data.remediation).toEqual(assessment);
  expect(data.suggested_fix_version).toBe("v1.2.4");
  expect(data.vulns[0].suggest_fix_version).toBe("v1.2.4");
  expect(data.vulns[0].fix_versions).toEqual(["1.2.4"]);

  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download PDF Report" }).click();
  const output = testInfo.outputPath("go-candidate.pdf");
  await (await download).saveAs(output);
  let content;
  try {
    ({ stdout: content } = await promisify(execFile)("pdftotext", ["-raw", output, "-"]));
  } catch (error) {
    if (error.code !== "ENOENT" || process.env.CI) throw error;
    testInfo.annotations.push({ type: "PDF text check", description: "Install Poppler to verify candidate versions" });
    return;
  }
  const report = content.replaceAll("\u200b", "");
  expect(report).toMatch(/^Advisory candidates[ \t]+v1\.2\.4(?:[ \t]|$)/m);
  expect(report).toContain("No verified version");
});

test("preserves KEV while conflicting installed versions await confirmation", async ({ page, service }, testInfo) => {
  await page.goto(service.url);
  const projectName = "KEV version evidence";
  const project = await createProject(page, projectName);
  const component = "fixture-remediation";
  const confirmed = "Confirmed version";
  const pending = "Conflicting version";
  for (const [version, purlVersion, expected] of [
    [pending, "2.0.0", false],
    [confirmed, "1.0.0", true],
  ]) {
    const [preview] = await Promise.all([
      page.waitForResponse((res) => new URL(res.url()).pathname.endsWith("/sboms/preview")),
      upload(page, sbom(component, "1.0.0", `pkg:npm/${component}@${purlVersion}`), version),
    ]);
    const { bom_result: { ComponentInfo }, remediation_by_component } = (await preview.json()).data;
    expect(remediation_by_component[component]).toMatchObject({
      priority: expected ? "urgent" : "elevated", kev_status: "listed", installed_confirmed: expected,
    });
    if (!expected) expect(remediation_by_component[component].upgrade).toBeFalsy();
    expect(ComponentInfo[component].installed_version).toMatchObject({
      package: component,
      version: "1.0.0",
      confirmed: expected,
    });
    expect(ComponentInfo[component].vulns.find((finding) => finding.id === "CVE-2025-99999").kev).toBe("listed");
  }

  await service.restart();
  await page.goto(service.url);
  await selectProject(page, project, projectName);
  for (const [version, priority, count, path] of [
    [pending, /1\. fixture-remediation 1\.0\.0 .*Component priority \| Prioritize remediation/, "Unknown", "pending.pdf"],
    [confirmed, /1\. fixture-remediation 1\.0\.0 .*Component priority \| Update immediately/, "1", "confirmed.pdf"],
  ]) {
    const response = await page.request.get(new URL(
      `/projects/${project}/sboms/${encodeURIComponent(version)}/report?lang=en`, service.url,
    ).href);
    expect(response.ok()).toBe(true);
    const output = testInfo.outputPath(path);
    await writeFile(output, await response.body());
    let text;
    try {
      ({ stdout: text } = await promisify(execFile)("pdftotext", ["-raw", output, "-"]));
    } catch (error) {
      if (error.code !== "ENOENT" || process.env.CI) throw error;
      testInfo.annotations.push({ type: "PDF text check", description: "Install Poppler to verify report wording" });
      return;
    }
    text = text.replaceAll("\u200b", "").replace(/\s+/g, " ");
    expect(text).toMatch(priority);
    expect(text).toMatch(new RegExp(`Components (?:to )?update immediately \\| ${count}(?: |$)`));
    expect(text).toContain("CVEs listed in CISA KEV 2");
    expect(text).toContain("CVE-2025-99999");
    if (version === pending) {
      expect(text).toMatch(/Confirm the installed .{0,50}version and exposure\./);
      expect(text).toMatch(/Target version Expected fixes npm ·(?: fixture-remediation)? 1\.0\.0 No verified version/);
      expect(text).toMatch(/Coverage (?:is )?unverified/);
    }
  }
});

test("keeps remediation findings and PDF download available when risk feeds fail", async ({ page, service }, testInfo) => {
  await service.restart({ failRiskFeeds: true });
  await page.goto(service.url);
  const project = await createProject(page, "Unavailable risk feeds");
  const [preview] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/sboms/preview")),
    upload(page, sbom("fixture-remediation", "1.0.0"), "Offline risk evidence"),
  ]);
  const { bom_result: previewBOM, remediation_by_component } = (await preview.json()).data;
  const assessment = remediation_by_component["fixture-remediation"];
  expect(assessment).toMatchObject({ kev_status: "unknown", priority: "attention" });
  await showHistory(page);
  await versionRow(page, "Offline risk evidence").locator(".version-load-btn").click();
  const [details] = await Promise.all([
    page.waitForResponse(res => new URL(res.url()).pathname.endsWith("/topology/component")),
    page.locator("#active-topology").getByRole("button", { name: "fixture-remediation" }).click(),
  ]);
  expect((await details.json()).data.remediation).toEqual(assessment);
  await expect(page.getByRole("region", { name: "Schedule assessment", exact: true })).toContainText("KEV unknown");
  await page.keyboard.press("Escape");
  expect(previewBOM.report_source.lev_archive_status).toBe("recent_epss");
  const finding = previewBOM.ComponentInfo["fixture-remediation"].vulns.find(vuln => vuln.id === "CVE-2025-99999");
  expect(finding).toMatchObject({ id: "CVE-2025-99999", cvss_score: "9.8" });
  expect(finding.epss).toBeUndefined();
  expect(finding.lev).toBeUndefined();
  expect(finding.kev).toBeUndefined();
  const response = await page.request.get(new URL(
    `/projects/${project}/sboms/Offline%20risk%20evidence/report?lang=zh-TW`, service.url,
  ).href);
  expect(response.status()).toBe(200);
  expect(response.headers()["content-type"]).toContain("application/pdf");
  const body = await response.body();
  expect(body.subarray(0, 5).toString()).toBe("%PDF-");
  const output = testInfo.outputPath("missing-risk-feeds-zh.pdf");
  await testInfo.attach("missing-risk-feeds-zh", { body, contentType: "application/pdf" });
  await writeFile(output, body);
  let text;
  try {
    ({ stdout: text } = await promisify(execFile)("pdftotext", ["-raw", output, "-"]));
  } catch (error) {
    if (error.code !== "ENOENT" || process.env.CI) throw error;
    testInfo.annotations.push({ type: "PDF text check", description: "Install Poppler to verify report wording" });
    return;
  }
  text = text.replaceAll("\u200b", "");
  expect(text).toMatch(/1\. fixture-remediation 1\.0\.0[\s\S]*?元件處理等級\s*\|\s*排程處理/);
  expect(text.replace(/\s+/g, " ")).toMatch(/建議升級版本 預計修補 npm ·(?: fixture-remediation)? 1\.0\.0 1\.3\.1/);
  expect(text).toContain("全部 3 筆");
  expect(text).toContain("EPSS：未取得");
  expect(text).toContain("LEV：未取得");
  const findingHeading = /^CVE-2025-99999[^\n]*$/m;
  expect(text).toMatch(findingHeading);
  const findingText = text.split(findingHeading)[1].split(/^\d+\. /m)[0];
  expect(findingText).toMatch(/EPSS\s+未取得/);
  expect(findingText).toMatch(/LEV\s*\|\s*未取得或未驗證/);
  expect(findingText).toContain("資料不足：EPSS, LEV, KEV");
});

test("explains a blank project name and lets the user correct it", async ({ page, service }) => {
  await page.goto(service.url);
  const name = page.locator("#project-name-input");
  await projectMenuAction(page, "New project");
  await name.fill("   ");
  await page.locator("#project-name-submit").click();
  await expect(name).toBeFocused();
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toHaveAccessibleDescription("Enter a new project name.");

  // The dialog is modal, so the language changes after closing it.
  await page.keyboard.press("Escape");
  await page.locator("#lang-zh").click();
  await projectMenuAction(page, "新增專案");
  await expect(name).not.toHaveAttribute("aria-invalid");
  await page.locator("#project-name-submit").click();
  await expect(name).toHaveAccessibleDescription("請輸入新專案名稱。");
  await name.fill("驗收專案");
  await expect(name).not.toHaveAttribute("aria-invalid");
  await expect(page.locator("#project-name-error")).toBeHidden();
  await page.locator("#project-name-submit").click();
  await expect(loadedProject(page)).toHaveText("驗收專案");
});

test("clears comparison status on reopening", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "History and comparison");
  await upload(page, sbom("history-fixture", "1.0.0"), "Before");
  await upload(page, sbom("history-fixture", "2.0.0"), "After");
  await page.locator("#main-tab-diff").click();
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("After");
  const { promise: pending, resolve: release } = Promise.withResolvers();
  await page.route("**/projects/*/diff?*", async route => {
    await pending;
    await route.continue();
  });
  const compare = page.locator("#diff-compare-btn");
  const status = page.locator("#diff-status");
  const loading = page.locator("#diff-result [data-i18n='loading']");
  try {
    await compare.click();
    await expect(status).toHaveText("Loading...");
    await expect(loading).toHaveText("Loading...");
    await expect(loading).toHaveCSS("animation-name", "none");
    await compare.click();
    await expect(status).toHaveText("Loading...");
    await page.locator("#lang-zh").click();
    await expect(status).toHaveText("載入中...");
    await expect(loading).toHaveText("載入中...");
    await page.locator("#lang-en").click();
  } finally {
    release();
  }
  await expect(loading).toHaveCount(0);
  await expect(status).not.toBeEmpty();
  await page.locator("#main-tab-analysis").click();
  await page.locator("#main-tab-diff").click();
  await expect(page.locator("#diff-result")).toBeEmpty();
  await expect(page.locator("#diff-status")).toBeEmpty();
});

test("announces comparison errors and clears them before retry", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Comparison status");
  await upload(page, sbom("status-fixture", "1.0.0"), "Before");
  await upload(page, sbom("status-fixture", "2.0.0"), "After");
  await page.locator("#main-tab-diff").click();

  const compare = page.locator("#diff-compare-btn");
  const panel = page.locator("#panel-diff");
  const error = panel.getByRole("status").filter({ hasText: /select two different|請選擇兩個不同/ });
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("Before");
  await compare.press("Enter");
  await expect(error).toHaveText("Please select two different versions.");
  await expect(compare).toBeFocused();
  await page.locator("#lang-zh").click();
  await expect(error).toHaveText("請選擇兩個不同的版本。");

  await page.locator("#diff-select-b").selectOption("After");
  await expect(error).toHaveCount(0);
  await compare.press("Enter");
  await expect(panel.getByRole("status")).toContainText(/共 .*項新增/);
  await expect(compare).toBeFocused();
  await expect(error).toHaveCount(0);

  await page.locator("#main-tab-analysis").click();
  await page.route("**/projects/*/versions", route => route.fulfill({ status: 503 }), { times: 1 });
  const comparisonTab = page.locator("#main-tab-diff");
  await comparisonTab.press("Enter");
  await expect(panel.getByRole("status")).toContainText("無法載入版本");
  await expect(comparisonTab).toBeFocused();
  await page.locator("#lang-en").click();
  await expect(panel.getByRole("status")).toContainText("Could not load versions.");
  await comparisonTab.press("Enter");
  await expect(compare).toBeEnabled();
  await expect(panel.getByRole("status")).toBeEmpty();
});

test("provides a labelled and keyboard-scrollable version history region", async ({ page, service }) => {
  await page.setViewportSize({ width: 320, height: 800 });
  await page.goto(service.url);
  await openNavDrawer(page);
  await createProject(page, "Version history region");
  await upload(page, sbom("history-fixture", "1.0.0"), "First release");
  await showHistory(page);
  await page.addStyleTag({ content: "#version-history-list table { min-width: 600px; }" });
  const tableRegion = page.getByRole("region", { name: "Imported SBOMs", exact: true });
  await expect(tableRegion.getByRole("table")).toBeVisible();
  const actions = tableRegion.getByRole("button");
  await expect(actions).toHaveCount(2);
  for (const action of await actions.all()) {
    const { width, height } = await action.boundingBox();
    expect(width).toBeGreaterThanOrEqual(24);
    expect(height).toBeGreaterThanOrEqual(24);
  }
  await expect(tableRegion).toHaveAttribute("tabindex", "0");
  await tableRegion.focus();
  await page.keyboard.press("ArrowRight");
  await expect.poll(() => tableRegion.evaluate(el => el.scrollLeft)).toBeGreaterThan(0);
  await page.keyboard.press("ArrowLeft");
  await expect.poll(() => tableRegion.evaluate(el => el.scrollLeft)).toBe(0);
  await page.keyboard.press("ArrowRight");
  await expect.poll(() => tableRegion.evaluate(el => el.scrollLeft)).toBeGreaterThan(0);
  const position = await tableRegion.evaluate(el => el.scrollLeft);
  await openNavDrawer(page);
  await page.locator("#lang-zh").click();
  await closeNavDrawer(page);
  const translatedRegion = page.getByRole("region", { name: "已匯入的 SBOM", exact: true });
  await expect(translatedRegion.getByRole("table")).toBeVisible();
  await expect.poll(() => translatedRegion.evaluate(el => el.scrollLeft)).toBe(position);
  await openNavDrawer(page);
  await page.locator("#lang-en").click();
  await closeNavDrawer(page);
  await expect.poll(() => tableRegion.evaluate(el => el.scrollLeft)).toBe(position);
});

test("translates pending and failed version history without interpreting error text", async ({ page, service }) => {
  let finish;
  const pending = new Promise(resolve => { finish = resolve; });
  await page.route("**/projects/*/versions", async route => {
    await pending;
    await route.fulfill({ status: 500, json: { error: 'Failure <b>quoted</b> "&"' } });
  });
  await page.goto(service.url);
  const history = page.locator("#version-history-list");
  const add = page.locator("#select-sbom-btn");
  try {
    await expect(history).toHaveText("Loading versions…");
    await expect(add).toBeDisabled();
    await page.locator("#lang-zh").click();
    await expect(history).toHaveText("正在載入版本…");
  } finally {
    finish();
  }
  // The service's own text is shown as plain text (it has no translation, so it
  // stays on a language change); adding a version stays possible.
  await expect(history.getByRole("alert")).toHaveText('Failure <b>quoted</b> "&"');
  await expect(history.getByRole("button", { name: "重試" })).toBeVisible();
  await expect(add).toBeEnabled();
  await page.locator("#lang-en").click();
  await expect(history.getByRole("alert")).toHaveText('Failure <b>quoted</b> "&"');
  await expect(history.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(history.locator("b")).toHaveCount(0);
});

test("retries a failed version history and shows the empty card", async ({ page, service }) => {
  let failures = 1;
  await page.route("**/projects/*/versions", route => {
    if (failures-- > 0) return route.fulfill({ status: 500, json: { error: "unavailable" } });
    return route.continue();
  });
  await page.goto(service.url);
  const history = page.locator("#version-history-list");
  const count = page.locator("#version-history-count");
  const retry = history.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  await expect(count).toBeHidden();
  await retry.click();
  await expect(page.getByRole("heading", { name: "Imported SBOMs", level: 2 })).toBeFocused();
  await expect(history).toHaveText("No versions yet. Import an SBOM to start.");
  await expect(count).toBeHidden();
  await expect(page.locator("#select-sbom-btn")).toBeEnabled();
  await expect(page.locator("#select-sbom-btn")).toHaveText("Import SBOM");
  await page.locator("#lang-zh").click();
  await expect(history).toHaveText("尚無版本，請先匯入 SBOM。");
  await expect(page.locator("#select-sbom-btn")).toHaveText("匯入 SBOM");
  await expect(page.getByRole("heading", { level: 2, name: "已匯入的 SBOM" })).toBeVisible();
});

test("opens versions in one tab bar and keeps the breadcrumb in step", async ({ page, service, browserName }) => {
  await page.goto(service.url);
  await createProject(page, "Tab fixtures");
  await upload(page, sbom("alpha-library", "1.0.0"), "Alpha");
  await upload(page, sbom("beta-library", "1.0.0"), "Beta");
  const crumb = page.getByRole("navigation", { name: "Breadcrumb" });
  const tabs = page.getByRole("tablist", { name: "SBOM Analysis" });
  const historyTab = tabs.getByRole("tab", { name: "Imported SBOMs" });
  const alpha = tabs.getByRole("tab", { name: "Alpha", exact: true });
  const beta = tabs.getByRole("tab", { name: "Beta", exact: true });
  const content = page.locator("#tab-content");
  await expect(crumb).toHaveText(/Tab fixtures\s*›?\s*SBOM Analysis\s*›?\s*Beta/);
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Beta");

  // Mouse: the history tab, then 「查看元件」 re-selects an open version.
  await historyTab.click();
  await expect(page.getByRole("tabpanel", { name: "Imported SBOMs" })).toBeVisible();
  await expect(content).toBeHidden();
  await expect(page.locator("#version-history-count")).toHaveText("2 versions");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Imported SBOMs");
  await versionRow(page, "Alpha").locator(".version-load-btn").click();
  await expect(alpha).toHaveAttribute("aria-selected", "true");
  await expect(alpha).toBeFocused();
  await expect(page.getByRole("tabpanel", { name: "Alpha" })).toContainText("alpha-library");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Alpha");
  await expect(tabs.getByRole("tab")).toHaveCount(3);

  // Keyboard: arrows move focus without selecting, Enter or Space selects,
  // Home and End jump, Tab leaves for the panel.
  await page.keyboard.press("ArrowLeft");
  await expect(historyTab).toBeFocused();
  await expect(alpha).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("End");
  await expect(beta).toBeFocused();
  await page.keyboard.press("Space");
  await expect(beta).toHaveAttribute("aria-selected", "true");
  await expect(beta).toHaveAttribute("tabindex", "0");
  await expect(alpha).toHaveAttribute("tabindex", "-1");
  await expect(content).toContainText("beta-library");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Beta");
  await page.keyboard.press("Home");
  await expect(historyTab).toBeFocused();
  await page.keyboard.press("ArrowLeft");
  await expect(beta).toBeFocused();
  await page.keyboard.press(browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab");
  await expect(content.getByRole("button", { name: "Download PDF Report" })).toBeFocused();

  // Closing the selected tab selects the one to its left and keeps focus on the tabs.
  await beta.focus();
  await page.keyboard.press("Delete");
  await expect(beta).toHaveCount(0);
  await expect(alpha).toHaveAttribute("aria-selected", "true");
  await expect(alpha).toBeFocused();
  await expect(content).toContainText("alpha-library");
  await page.locator('#file-tabs [data-version="Alpha"] .sbom-tab-close').click();
  await expect(alpha).toHaveCount(0);
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expect(historyTab).toBeFocused();
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Imported SBOMs");

  // Language: breadcrumb, tab list name and count follow.
  await page.locator("#lang-zh").click();
  const zhCrumb = page.getByRole("navigation", { name: "目前位置" });
  await expect(zhCrumb).toHaveText(/Tab fixtures\s*›?\s*SBOM 分析\s*›?\s*已匯入的 SBOM/);
  await expect(page.getByRole("tablist", { name: "SBOM 分析" })).toBeVisible();
  await expect(page.locator("#version-history-count")).toHaveText("共 2 個版本");

  // Compare view: no tab bar; the breadcrumb names the compared pair once shown.
  await page.locator("#main-tab-diff").click();
  await expect(page.locator("#analysis-tabbar")).toBeHidden();
  await expect(zhCrumb.locator("[aria-current='page']")).toHaveText("版本比對");
  await page.locator("#diff-select-a").selectOption("Alpha");
  await page.locator("#diff-select-b").selectOption("Beta");
  await page.locator("#diff-compare-btn").click();
  await expect(zhCrumb.locator("[aria-current='page']")).toHaveText("Alpha → Beta");
  await page.locator("#lang-en").click();
  await expect(crumb).toHaveText(/Tab fixtures\s*›?\s*Compare Versions\s*›?\s*Alpha → Beta/);
  await page.locator("#main-tab-analysis").click();
  await expect(page.locator("#analysis-tabbar")).toBeVisible();
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Imported SBOMs");

  // Switching project closes the version tabs and returns to the history tab.
  await versionRow(page, "Beta").locator(".version-load-btn").click();
  await expect(beta).toHaveAttribute("aria-selected", "true");
  await createProject(page, "Empty fixtures");
  await expect(tabs.getByRole("tab")).toHaveCount(1);
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expect(crumb).toHaveText(/Empty fixtures\s*›?\s*SBOM Analysis\s*›?\s*Imported SBOMs/);
  await expect(page.locator("#version-history-list")).toHaveText("No versions yet. Import an SBOM to start.");
  await expect(page.locator("#version-history-count")).toBeHidden();
});

test("version rows open a menu to download the report, rename and delete through dialogs", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Row fixtures");
  await upload(page, sbom("alpha-library", "1.0.0"), "Alpha");
  await upload(page, sbom("beta-library", "1.0.0"), "Beta");
  await showHistory(page);
  const count = page.locator("#version-history-count");
  const notice = page.locator("#version-history-notice");
  const more = versionRow(page, "Beta").locator(".version-menu-btn");
  const menu = page.getByRole("menu", { name: "More actions for Beta" });
  await expect(more).toHaveAccessibleName("More actions for Beta");
  await expect(page.locator("#version-history-list th").last()).toHaveText("Actions");

  // Keyboard: the menu opens on its first item; Esc returns to 「⋯」.
  await more.focus();
  await page.keyboard.press("Enter");
  await expect(more).toHaveAttribute("aria-expanded", "true");
  await expect(menu.getByRole("menuitem")).toHaveText(["Download PDF Report", "Rename", "Delete"]);
  await expect(menu.getByRole("menuitem", { name: "Download PDF Report" })).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(menu.getByRole("menuitem", { name: "Rename" })).toBeFocused();
  await page.keyboard.press("End");
  await expect(menu.getByRole("menuitem", { name: "Delete" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(more).toHaveAttribute("aria-expanded", "false");
  await expect(more).toBeFocused();

  // Download from the row: a failure, then the file; the message follows the language.
  await page.route("**/report?*", route => route.fulfill({ status: 500 }), { times: 1 });
  await rowMenuAction(page, "Beta", "Download PDF Report");
  await expect(notice).toHaveText("Could not create the PDF report. Please try again.");
  await expect(more).toBeFocused();
  // The menu reopened while the report is prepared shows the item as busy, and
  // frees it when the report arrives, without being closed and opened again.
  let releaseReport;
  const heldReport = new Promise(resolve => { releaseReport = resolve; });
  await page.route("**/report?*", async route => { await heldReport; await route.continue(); }, { times: 1 });
  const downloadEvent = page.waitForEvent("download");
  await rowMenuAction(page, "Beta", "Download PDF Report");
  await more.click();
  const busyItem = menu.getByRole("menuitem", { name: "Download PDF Report" });
  await expect(busyItem).toHaveAttribute("aria-disabled", "true");
  releaseReport();
  const download = await downloadEvent;
  await expect(busyItem).not.toHaveAttribute("aria-disabled", "true");
  await expect(menu).toBeVisible();
  await page.keyboard.press("Escape");
  expect(download.suggestedFilename()).toMatch(/^Beta.*\.pdf$/i);
  await expect(notice).toContainText(download.suggestedFilename());
  await page.locator("#lang-zh").click();
  await expect(notice).toHaveText(`已交由瀏覽器下載 ${download.suggestedFilename()}，請在瀏覽器的下載清單查找。`);

  // Rename: a name in use stays in the dialog; Esc returns to 「⋯」.
  await rowMenuAction(page, "Beta", "重新命名");
  const rename = page.getByRole("dialog", { name: "重新命名版本" });
  const nameField = rename.getByRole("textbox", { name: "版本名稱" });
  await expect(nameField).toBeFocused();
  await expect(nameField).toHaveValue("Beta");
  await nameField.fill("Alpha");
  await page.locator("#version-rename-submit").click();
  await expect(page.locator("#version-rename-error")).toHaveText("版本「Alpha」已存在，請改用其他版本名稱。");
  await expect(nameField).toHaveAttribute("aria-invalid", "true");
  await expect(nameField).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(rename).toBeHidden();
  await expect(more).toBeFocused();

  // Rename with the version open in a tab: the row and the tab follow.
  await versionRow(page, "Beta").locator(".version-load-btn").click();
  await showHistory(page);
  await rowMenuAction(page, "Beta", "重新命名");
  await nameField.fill("Beta 2");
  await page.locator("#version-rename-submit").click();
  await expect(rename).toBeHidden();
  await expect(versionRow(page, "Beta 2").locator(".version-menu-btn")).toBeFocused();
  await expect(page.getByRole("tab", { name: "Beta 2", exact: true })).toBeVisible();

  // Delete fails: the card says so and offers 重新載入.
  await page.route("**/sboms/Alpha", route => route.request().method() === "DELETE"
    ? route.fulfill({ status: 404, json: { error: "SBOM <b>not</b> found" } }) : route.continue(), { times: 1 });
  await rowMenuAction(page, "Alpha", "刪除");
  const confirm = page.getByRole("dialog", { name: "刪除版本" });
  await expect(confirm).toContainText("確定要刪除版本「Alpha」？");
  await expect(page.locator("#version-delete-cancel")).toBeFocused();
  await page.locator("#version-delete-submit").click();
  await expect(confirm).toBeHidden();
  await expect(notice.getByRole("alert")).toHaveText("SBOM <b>not</b> found");
  const reload = notice.getByRole("button", { name: "重新載入" });
  await expect(reload).toBeFocused();
  await expect(notice.locator("b")).toHaveCount(0);
  await page.locator("#lang-en").click();
  await expect(notice.getByRole("alert")).toHaveText("SBOM <b>not</b> found");
  await notice.getByRole("button", { name: "Reload" }).click();
  await expect(notice).toBeEmpty();
  await expect(page.getByRole("heading", { name: "Imported SBOMs", level: 2 })).toBeFocused();

  // Delete with the version open in a tab: the row, the tab and one from the count go.
  await expect(count).toHaveText("2 versions");
  await rowMenuAction(page, "Beta 2", "Delete");
  await page.locator("#version-delete-submit").click();
  await expect(versionRow(page, "Beta 2")).toHaveCount(0);
  await expect(page.getByRole("tab", { name: "Beta 2", exact: true })).toHaveCount(0);
  await expect(count).toHaveText("1 version");
  await expect(versionRow(page, "Alpha").locator(".version-load-btn")).toBeFocused();
  await rowMenuAction(page, "Alpha", "Delete");
  await page.locator("#version-delete-submit").click();
  await expect(page.locator("#version-history-list")).toHaveText("No versions yet. Import an SBOM to start.");
  await expect(count).toBeHidden();
  await expect(page.locator("#select-sbom-btn")).toBeFocused();
});

test("opens the project menu from the keyboard and switches projects", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Alpha");
  await createProject(page, "Bravo");
  const switcher = page.locator("#project-menu-btn");
  const menu = page.locator("#project-menu");
  const items = menu.locator("[role^='menuitem']");
  const item = name => menu.getByRole(/^menuitem/.test(name) ? name : "menuitem", { name, exact: true });

  await switcher.focus();
  await page.keyboard.press("Enter");
  await expect(switcher).toHaveAttribute("aria-expanded", "true");
  await expect(items).toHaveText(["default", "Alpha", "Bravo", "New project", "Rename project", "Delete project"]);
  await expect(items.first()).toBeFocused();
  await expect(menu.getByRole("menuitemradio", { name: "Bravo" })).toHaveAttribute("aria-checked", "true");
  await expect(menu.getByRole("menuitemradio", { name: "Alpha" })).toHaveAttribute("aria-checked", "false");
  await expect(menu.getByRole("group", { name: "Projects" })).toBeVisible();
  await expect(menu.getByRole("group", { name: "Current project: Bravo" })).toBeVisible();

  await page.keyboard.press("ArrowUp");
  await expect(item("Delete project")).toBeFocused();
  await page.keyboard.press("Home");
  await expect(items.first()).toBeFocused();
  await page.keyboard.press("End");
  await expect(item("Delete project")).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(items.first()).toBeFocused();
  await page.keyboard.press("r");
  await expect(item("Rename project")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(menu).toBeHidden();
  await expect(switcher).toHaveAttribute("aria-expanded", "false");
  await expect(switcher).toBeFocused();

  // ↑ opens on the last item; Tab closes the menu and keeps focus on the switcher.
  await page.keyboard.press("ArrowUp");
  await expect(item("Delete project")).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(menu).toBeHidden();
  await expect(switcher).toBeFocused();

  // Choosing a project from the keyboard switches to it.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("ArrowDown");
  await expect(menu.getByRole("menuitemradio", { name: "Alpha" })).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(menu).toBeHidden();
  await expect(switcher).toBeFocused();
  await expect(loadedProject(page)).toHaveText("Alpha");
  await expect(switcher).toHaveAccessibleName("Project: Alpha");

  // A press outside closes the menu.
  await switcher.click();
  await expect(menu).toBeVisible();
  const box = await menu.boundingBox();
  const viewport = page.viewportSize();
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x + box.width).toBeLessThanOrEqual(viewport.width);
  await page.mouse.click(viewport.width - 20, viewport.height - 20);
  await expect(menu).toBeHidden();
  await expect(switcher).toHaveAttribute("aria-expanded", "false");
});

test("shows the designed project errors in the dialogs with busy state and focus", async ({ page, service }) => {
  await page.goto(service.url);
  await page.locator("#lang-zh").click();
  await createProject(page, "核心簽章服務");
  await createProject(page, "資安防護入口網");
  const switcher = page.locator("#project-menu-btn");
  const name = page.locator("#project-name-input");
  const error = page.locator("#project-name-error");

  // Duplicate name: the sentence for the service's code, the field is marked and focused.
  await projectMenuAction(page, "新增專案");
  await expect(page.getByRole("dialog", { name: "新增專案" })).toBeVisible();
  await name.fill("核心簽章服務");
  await page.locator("#project-name-submit").click();
  await expect(error).toHaveText("專案「核心簽章服務」已存在，請改用其他名稱。");
  await expect(name).toBeFocused();
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toHaveAccessibleDescription("專案「核心簽章服務」已存在，請改用其他名稱。");
  await page.locator("#project-name-cancel").click();
  await expect(page.locator("#project-name-dialog")).toBeHidden();
  await expect(switcher).toBeFocused();

  // Rename while the project disappears: busy, then the not-found message.
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/projects/*", async route => {
    if (route.request().method() !== "PUT") return route.continue();
    await held;
    await route.fulfill({ status: 404, contentType: "application/json", body: JSON.stringify({ error: "Project not found" }) });
  });
  await projectMenuAction(page, "重新命名專案");
  await expect(page.getByRole("dialog", { name: "重新命名專案" })).toBeVisible();
  await expect(name).toHaveValue("資安防護入口網");
  await expect(name).toBeFocused();
  await name.fill("資安防護入口網-v2");
  await page.locator("#project-name-submit").click();
  await expect(page.locator("#project-name-submit")).toBeDisabled();
  await expect(page.locator("#project-name-submit")).toHaveClass(/control-busy/);
  await expect(page.locator("#project-name-cancel")).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(page.locator("#project-name-dialog")).toBeVisible();
  release();
  await expect(error).toHaveText("Project not found");
  await expect(page.locator("#project-name-submit")).toBeDisabled();
  await expect(page.locator("#project-name-cancel")).toBeFocused();
  await expect(name).not.toHaveAttribute("aria-invalid");
  await page.keyboard.press("Escape");
  await expect(page.locator("#project-name-dialog")).toBeHidden();
  await expect(switcher).toBeFocused();
  await expect(loadedProject(page)).toHaveText("資安防護入口網");
  await page.unroute("**/projects/*");

  // Delete confirmation: the project's name in the question, focus on 取消.
  await projectMenuAction(page, "刪除專案");
  const confirm = page.getByRole("dialog", { name: "刪除專案" });
  await expect(confirm).toBeVisible();
  await expect(page.locator("#project-delete-text")).toHaveText("確定要從應用程式刪除專案「資安防護入口網」？\nSBOM 資料仍保留在資料庫。");
  await expect(page.locator("#project-delete-cancel")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(confirm).toBeHidden();
  await expect(switcher).toBeFocused();
  await expect(loadedProject(page)).toHaveText("資安防護入口網");
});

test("shows the no-project state after deleting every project and creates one from it", async ({ page, service }) => {
  await page.goto(service.url);
  await expect(loadedProject(page)).toHaveText("default");
  await projectMenuAction(page, "Delete project");
  await page.locator("#project-delete-submit").click();
  const empty = page.locator("#project-empty");
  await expect(empty).toBeVisible();
  await expect(empty).toHaveText(/No projects yet\. Create a project to get started\.\s*New project/);
  await expect(page.locator("#project-menu-btn-text")).toHaveText("Select project");
  await expect(page.locator("#breadcrumb-list")).toHaveText("SBOM Analysis");
  await expect(page.locator("#analysis-tabbar")).toBeHidden();
  await expect(page.locator("#history-panel")).toBeHidden();
  await expect(page.locator("#project-menu-btn")).toBeFocused();
  // The compare view is not left blank either.
  await page.locator("#main-tab-diff").click();
  await expect(page.locator("#diff-result")).toHaveText("At least two versions are needed to compare.");
  await page.locator("#main-tab-analysis").click();
  await expect(empty).toBeVisible();

  await page.locator("#project-menu-btn").click();
  await expect(page.locator("#project-menu [role^='menuitem']")).toHaveText(["New project"]);
  await page.keyboard.press("Escape");

  await page.locator("#lang-zh").click();
  await expect(page.locator("#project-empty-text")).toHaveText("尚未建立專案，請先新增專案。");
  await expect(page.locator("#project-menu-btn-text")).toHaveText("選擇專案");
  await expect(page.locator("#breadcrumb-list")).toHaveText("SBOM 分析");

  const create = page.locator("#project-empty-create");
  await create.click();
  await expect(page.getByRole("dialog", { name: "新增專案" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(create).toBeFocused();
  await create.click();
  await page.locator("#project-name-input").fill("第一個專案");
  await page.locator("#project-name-submit").click();
  await expect(loadedProject(page)).toHaveText("第一個專案");
  await expect(empty).toBeHidden();
  await expect(page.locator("#analysis-tabbar")).toBeVisible();
  await expect(page.locator("#version-history-list")).toHaveText("尚無版本，請先匯入 SBOM。");
  await expect(page.locator("#project-menu-btn")).toBeFocused();
});

// A CycloneDX file with a dependency tree: root → alpha, gamma; alpha → beta.
function treeSbom() {
  const library = (name, version) => ({ type: "library", name, version, "bom-ref": name, purl: `pkg:npm/${name}@${version}` });
  return cyclonedx("tree.json", [library("alpha", "1.0.0"), library("beta", "2.0.0"), library("gamma", "3.0.0")], [
    { ref: "root", dependsOn: ["alpha", "gamma"] },
    { ref: "alpha", dependsOn: ["beta"] },
    { ref: "beta", dependsOn: [] },
    { ref: "gamma", dependsOn: [] },
  ]);
}

// Saves the three-component tree as a version.
async function uploadTree(page, version) {
  await openPreview(page, treeSbom(), 3);
  await savePreview(page, version);
}

test("opens component details in a drawer beside the topology and a sheet on narrow screens", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Drawer fixtures");
  await uploadTree(page, "R1");
  await upload(page, sbom("other-library", "1.0.0"), "R2");
  await page.getByRole("tab", { name: "R1", exact: true }).click();
  const list = page.locator("#active-topology");
  const alpha = list.getByRole("button", { name: "alpha", exact: true });
  const gamma = list.getByRole("button", { name: "gamma", exact: true });
  const drawer = page.locator("#component-drawer");
  const isModal = () => drawer.evaluate(el => el.matches(":modal"));

  // Opening: a non-modal dialog beside the list, focus on Close, the row marked.
  await alpha.click();
  const alphaDetails = page.getByRole("dialog", { name: "Component details for alpha (Version: R1 · 1.0.0)" });
  await expect(alphaDetails).toBeVisible();
  await expect(alphaDetails.getByRole("button", { name: "Close" })).toBeFocused();
  await expect(page.locator("#component-drawer-content")).toContainText("alpha");
  expect(await isModal()).toBe(false);
  await expect(alpha).toHaveAttribute("aria-current", "true");
  await expect(gamma).toBeVisible();
  const [listBox, drawerBox] = await Promise.all([list.boundingBox(), drawer.boundingBox()]);
  expect(drawerBox.x).toBeGreaterThanOrEqual(listBox.x + listBox.width);
  expect(Math.round(drawerBox.width)).toBe(500);

  // Another row: the drawer follows, the marking moves.
  await gamma.click();
  await expect(page.getByRole("dialog", { name: "Component details for gamma (Version: R1 · 3.0.0)" })).toBeVisible();
  await expect(alpha).not.toHaveAttribute("aria-current", "true");
  await expect(gamma).toHaveAttribute("aria-current", "true");

  // Esc and Close return focus to the row that opened the drawer.
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(gamma).toBeFocused();
  await expect(gamma).not.toHaveAttribute("aria-current", "true");
  await alpha.focus();
  await page.keyboard.press("Enter");
  await expect(alphaDetails).toBeVisible();
  await alphaDetails.getByRole("button", { name: "Close" }).click();
  await expect(drawer).toBeHidden();
  await expect(alpha).toBeFocused();

  // A slow response for an earlier row never replaces the current one.
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/topology/component?component=alpha", async route => {
    await held;
    await route.continue().catch(() => {});
  }, { times: 1 });
  await alpha.click();
  await gamma.click();
  await expect(page.locator("#component-drawer-title")).toHaveText("Component details for gamma (Version: R1 · 3.0.0)");
  release();
  await page.waitForTimeout(300);
  await expect(page.locator("#component-drawer-title")).toHaveText("Component details for gamma (Version: R1 · 3.0.0)");
  await expect(page.locator("#component-drawer-content")).toContainText("gamma");
  await expect(page.locator("#component-drawer-content")).not.toContainText("1.0.0");

  // Language change keeps the drawer open and translates it.
  await page.locator("#lang-zh").click();
  await expect(page.getByRole("dialog", { name: "元件詳細資訊：gamma（版本：R1 · 3.0.0）" })).toBeVisible();
  await expect(drawer.getByRole("button", { name: "關閉" })).toBeVisible();
  await expect(page.locator("#component-drawer-content")).toContainText("元件名稱");
  await page.locator("#lang-en").click();
  await expect(page.locator("#component-drawer-content")).toContainText("Component Name");

  // Switching tabs closes the drawer; it does not come back with the tab.
  await page.getByRole("tab", { name: "R2", exact: true }).click();
  await expect(drawer).toHaveCount(0);
  await page.getByRole("tab", { name: "R1", exact: true }).click();
  await expect(alpha).toBeVisible();
  await expect(page.locator("#component-drawer")).toHaveCount(0);

  // Search results still open the centred dialog.
  await alpha.click();
  await expect(alphaDetails).toBeVisible();
  await page.locator("#search-input").fill("beta");
  const result = page.locator("#search-results").getByRole("button", { name: /beta.*R1/ });
  await result.click();
  const centred = page.locator("#component-modal");
  await expect(centred).toBeVisible();
  expect(await centred.evaluate(el => el.matches(":modal"))).toBe(true);
  await page.keyboard.press("Escape");
  await expect(centred).toBeHidden();
  await expect(alphaDetails).toBeVisible();
  await page.locator("#search-clear-btn").click();

  // Phone width: the open drawer becomes a full-screen modal sheet, and closing it
  // returns focus to the row.
  await page.setViewportSize({ width: 390, height: 800 });
  await expect.poll(isModal).toBe(true);
  const sheet = await drawer.boundingBox();
  expect(Math.round(sheet.width)).toBe(390);
  expect(Math.round(sheet.x)).toBe(0);
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(alpha).toBeFocused();
  await gamma.click();
  await expect.poll(isModal).toBe(true);
  await expect(drawer.getByRole("button", { name: "Close" })).toBeFocused();
  await drawer.getByRole("button", { name: "Close" }).click();
  await expect(gamma).toBeFocused();
  await page.setViewportSize({ width: 1280, height: 720 });

  // A project switch closes the drawer.
  await alpha.click();
  await expect(alphaDetails).toBeVisible();
  await createProject(page, "Second drawer project");
  await expect(page.locator("#component-drawer")).toHaveCount(0);
});

test("filters the topology by vulnerability, level and name, also on a large list", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Filter fixtures");
  await uploadTree(page, "Tree");
  await upload(page, sbom("other-library", "1.0.0"), "Other");
  // The tree gains 840 extra rows on its first level; two rows are marked vulnerable.
  const extra = Array.from({ length: 840 }, (_, i) => `bulk-${String(i).padStart(3, "0")}`);
  await page.route("**/sboms/Tree/topology", async route => {
    const response = await route.fetch();
    const json = await response.json();
    const root = json.data.find(level => level.level === 0);
    root.components.push(...extra);
    root.components_with_vuln = ["alpha"];
    const first = json.data.find(level => level.level === 1);
    first.components_with_vuln_dep = ["beta"];
    await route.fulfill({ response, json });
  });
  await page.getByRole("tab", { name: "Tree", exact: true }).click();
  const list = page.locator("#active-topology");
  const scope = page.getByRole("group", { name: "Components shown" });
  const all = scope.getByRole("radio", { name: "All Components (843)" });
  const vulnerable = scope.getByRole("radio", { name: "Vulnerable Only (2)" });
  const level = page.getByRole("combobox", { name: "Level" });
  const name = page.getByRole("textbox", { name: "Filter components" });
  const rows = list.locator(".topology-row:visible");
  const groups = list.locator(".topology-group:visible");
  const noMatch = page.getByText("No components match the filters.");
  // The radios are drawn by their labels; a pointer chooses through the label.
  const choose = radio => radio.locator("..").click();
  await expect(all).toBeChecked();
  await expect(level).toHaveValue("all");
  await expect(name).toHaveAttribute("placeholder", "Enter component name…");
  // With room for one row the name field is 280px wide at the right edge of
  // the bar; in a narrower bar it takes its own full-width row.
  const fieldBox = () => page.evaluate(() => {
    const bar = document.querySelector(".topology-filter").getBoundingClientRect();
    const field = document.querySelector(".topology-filter-field").getBoundingClientRect();
    const controls = document.querySelector(".topology-filter-controls").getBoundingClientRect();
    return {
      width: Math.round(field.width), rightGap: Math.round(bar.right - field.right),
      fullWidth: Math.round(field.width) === Math.round(bar.width), below: field.top >= controls.bottom,
    };
  });
  await expect.poll(fieldBox).toEqual({ width: 280, rightGap: 0, fullWidth: false, below: false });
  await page.setViewportSize({ width: 700, height: 720 });
  await expect.poll(fieldBox).toMatchObject({ rightGap: 0, fullWidth: true, below: true });
  await page.setViewportSize({ width: 1280, height: 720 });
  await expect.poll(fieldBox).toMatchObject({ width: 280, below: false });
  await expect(list.getByRole("button", { name: "Show all 842 components" })).toBeVisible();

  // Only vulnerable: own vulnerabilities and vulnerable dependencies.
  await choose(vulnerable);
  await expect(rows).toHaveCount(2);
  await expect(rows.nth(0)).toContainText("alpha");
  await expect(rows.nth(1)).toContainText("beta");
  await expect(groups).toHaveCount(2);

  // Level: one group; combined with the switch.
  await level.selectOption({ label: "Level: 1" });
  await expect(groups).toHaveCount(1);
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("beta");
  await choose(all);
  await expect(rows).toHaveCount(1);
  await level.selectOption({ label: "Level: Root Level" });
  await expect(groups).toHaveCount(1);
  await expect(list.getByRole("button", { name: "Show all 842 components" })).toBeVisible();

  // Name: live, case-insensitive; "show all" counts the matching rows.
  await name.fill("BULK-1");
  await expect(rows).toHaveCount(10);
  await expect(list.getByRole("button", { name: "Show all 100 components" })).toBeVisible();
  await name.fill("bulk-12");
  await expect(rows).toHaveCount(10);
  await expect(list.getByRole("button", { name: /Show all/ })).toHaveCount(0);
  await name.fill("bulk-839");
  await expect(rows).toHaveCount(1);
  await choose(vulnerable);
  await expect(groups).toHaveCount(0);
  await expect(noMatch).toBeVisible();
  await choose(all);
  await expect(noMatch).toBeHidden();

  // Esc empties the name field and keeps focus there; not the Esc that cancels
  // an input-method composition.
  await name.focus();
  await name.evaluate(el => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", isComposing: true, bubbles: true, cancelable: true })));
  await expect(name).not.toHaveValue("");
  await page.keyboard.press("Escape");
  await expect(name).toHaveValue("");
  await expect(name).toBeFocused();
  await level.selectOption("all");

  // Large list: every keystroke filters the 843 rows in the browser.
  const requests = [];
  page.on("request", request => requests.push(request.url()));
  await name.pressSequentially("bulk-5", { delay: 20 });
  await expect(list.getByRole("button", { name: "Show all 100 components" })).toBeVisible();
  await list.getByRole("button", { name: "Show all 100 components" }).click();
  await expect(rows).toHaveCount(100);
  // Focus went to the first revealed row; type at the end of the field again.
  await name.focus();
  await page.keyboard.press("End");
  await page.keyboard.type("0");
  await expect(rows).toHaveCount(10);
  expect(requests.filter(url => /\/topology/.test(url))).toEqual([]);

  // A filter that hides the row in the drawer leaves the drawer open; closing it
  // then puts focus in the name field.
  await name.fill("alpha");
  await list.getByRole("button", { name: /^alpha\b/ }).click();
  await expect(page.locator("#component-drawer")).toBeVisible();
  await name.fill("gamma");
  await expect(list.getByRole("button", { name: /^alpha\b/ })).toHaveCount(0);
  await page.locator("#component-drawer-close").click();
  await expect(name).toBeFocused();

  // The filter stays with its tab and follows the language.
  await choose(vulnerable);
  await page.getByRole("tab", { name: "Other", exact: true }).click();
  await expect(page.getByRole("radio", { name: "All Components (1)" })).toBeChecked();
  await expect(page.getByRole("textbox", { name: "Filter components" })).toHaveValue("");
  await page.getByRole("tab", { name: "Tree", exact: true }).click();
  await expect(vulnerable).toBeChecked();
  await expect(name).toHaveValue("gamma");
  await expect(noMatch).toBeVisible();
  await page.locator("#lang-zh").click();
  await expect(page.getByRole("group", { name: "顯示範圍" }).getByRole("radio", { name: "只看含漏洞 (2 個)" })).toBeChecked();
  await expect(page.getByRole("textbox", { name: "篩選此版本元件" })).toHaveAttribute("placeholder", "輸入元件名稱…");
  await expect(page.getByText("沒有符合篩選條件的元件。")).toBeVisible();
  await expect(page.getByRole("combobox", { name: "層級" }).locator("option").first()).toHaveText("層級：全部");
  await page.locator("#lang-en").click();
});

test("component details show two-line findings, long advisories, paths and retries", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Details content");
  await uploadTree(page, "R1");
  const longDetails = [
    "### Overview", "First paragraph of the advisory.", "", "### Affected", "- one", "- two", "- three",
    "", "```js", "jwt.verify(token, key);", "", "jwt.decode(token);", "```", "",
    "### References", "[advisory](https://example.com/advisory)", "", "Last line.",
  ].join("\n");
  const component = {
    name: "alpha", version: "1.0.0", licences: "", vuln_number: 3,
    vulns: [
      { id: "CVE-2021-1", cvss_score: "0.0", epss: "0", lev: "0.000001", summary: "First", details: longDetails },
      { id: "CVE-2021-1", cvss_score: "7.2", epss: "0.2061", epss_partial: true },
      { id: "", cvss_score: "" },
    ],
  };
  const paths = Array.from({ length: 5 }, (_, i) => ({ start: "alpha", end: "beta", path: ["alpha", `hop-${i}`, "beta"] }));
  let componentCalls = 0;
  let pathCalls = 0;
  await page.route("**/topology/component?*", route => (++componentCalls === 1
    ? route.fulfill({ status: 500, contentType: "application/json", body: "{}" })
    : route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: component }) })));
  await page.route("**/topology/component/vuln-dep?*", route => (++pathCalls <= 2
    ? route.fulfill({ status: 500, contentType: "application/json", body: "{}" })
    : route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: paths }) })));

  await page.getByRole("tab", { name: "R1", exact: true }).click();
  await page.locator("#active-topology").getByRole("button", { name: "alpha", exact: true }).click();
  const content = page.locator("#component-drawer-content");

  // The whole details failed: message and 「重試」.
  await expect(content).toContainText("Could not load component details. Please try again.");
  await content.getByRole("button", { name: "Retry" }).click();

  // Loaded, but the paths failed: only that section offers 「重試」.
  await expect(content).toContainText("Could not load the dependency vulnerability paths. Please try again.");
  await expect(content.locator(".cd-info")).toContainText("No data");
  // The paths arrive while the person has gone on to the name filter: focus
  // stays there.
  await content.getByRole("button", { name: "Retry" }).evaluate(button => {
    button.click();
    document.getElementById("topology-filter-name").focus();
  });
  const showAll = content.getByRole("button", { name: "Show all 5 paths" });
  await expect(showAll).toBeVisible();
  await expect(page.locator("#topology-filter-name")).toBeFocused();
  await expect(content.locator(".cd-path:visible")).toHaveCount(3);
  await showAll.click();
  await expect(content.locator(".cd-path:visible")).toHaveCount(5);
  await expect(content.getByRole("button", { name: "Show less" })).toBeFocused();
  await expect(content).toContainText("beta (Vulnerable)");

  // Rows: count with its unit, designed values, and rows with the same id open on their own.
  await expect(content.locator(".cd-count")).toHaveText("3");
  const rows = content.locator(".cd-vuln-header");
  await expect(rows.nth(0)).toContainText("0.00%");
  await expect(rows.nth(0)).toContainText("< 0.01%");
  await expect(rows.nth(1)).toContainText("At least 20.61%");
  await expect(rows.nth(1)).toContainText("Unavailable");
  await expect(rows.nth(2)).toContainText("No identifier");
  await expect(rows.nth(2)).toContainText("No data");
  await rows.nth(1).click();
  await expect(rows.nth(1)).toHaveAttribute("aria-expanded", "true");
  await expect(rows.nth(0)).toHaveAttribute("aria-expanded", "false");
  await expect(content.locator("#drawer-vuln-body-1")).toContainText("The advisory provides no description.");

  // A long advisory is clipped after six lines until 「顯示完整內容」.
  await rows.nth(0).click();
  const text = content.locator("#drawer-vuln-details-0");
  const toggle = content.getByRole("button", { name: "Show full text" });
  await expect(toggle).toBeVisible();
  expect(await text.evaluate(el => el.scrollHeight > el.clientHeight + 1)).toBe(true);
  await expect(text.locator("code").first()).toHaveText("jwt.verify(token, key);\n\njwt.decode(token);");
  await toggle.click();
  await expect(content.getByRole("button", { name: "Show less", exact: true }).last()).toHaveAttribute("aria-expanded", "true");
  expect(await text.evaluate(el => el.scrollHeight <= el.clientHeight + 1)).toBe(true);
  // Collapsed again, keyboard focus on a link in the clipped part shows the full text.
  await content.locator("[data-action='toggle-details']").click();
  await expect(content.locator("[data-action='toggle-details']")).toHaveAttribute("aria-expanded", "false");
  await text.getByRole("link", { name: "advisory" }).focus();
  await expect(content.locator("[data-action='toggle-details']")).toHaveAttribute("aria-expanded", "true");

  // Language change keeps what was opened.
  await page.locator("#lang-zh").click();
  await expect(content.locator(".cd-count")).toHaveText("3 筆");
  await expect(rows.nth(0)).toHaveAttribute("aria-expanded", "true");
  await expect(content.getByRole("button", { name: "收合內容" })).toBeVisible();
  await expect(content.getByRole("button", { name: "顯示較少" })).toBeVisible();

  // A component the version no longer has: the sentence names it, on screen
  // and in the announcement.
  await page.unroute("**/topology/component?*");
  await page.route("**/topology/component?*", route => route.fulfill({ status: 404, json: { error: "component not found", code: "COMPONENT_NOT_FOUND", params: { component: "beta" } } }));
  await page.locator("#active-topology").getByRole("button", { name: "beta", exact: true }).click();
  await expect(content).toContainText("此版本中找不到元件「beta」。");
  await expect(page.locator("#component-drawer-status")).toHaveText("此版本中找不到元件「beta」。");
});

// With one finding there is nothing to scan first, so it is shown open; with
// two or more, all stay collapsed (the reader picks one).
test("a component's only finding is open when its details load; several findings stay collapsed", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Single finding");
  await uploadTree(page, "R1");
  const finding = (id, summary) => ({ id, cvss_score: "7.2", epss: "0.2", summary });
  const components = {
    alpha: { name: "alpha", version: "1.0.0", licences: "", vuln_number: 1, vulns: [finding("CVE-2021-1", "Only one")] },
    beta: { name: "beta", version: "2.0.0", licences: "", vuln_number: 2, vulns: [finding("CVE-2021-2", "First"), finding("CVE-2021-3", "Second")] },
  };
  await page.route("**/topology/component?*", route => {
    const name = new URL(route.request().url()).searchParams.get("component");
    return route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: components[name] }) });
  });
  await page.route("**/topology/component/vuln-dep?*", route => route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: [] }) }));

  // The drawer of a version tab.
  await page.getByRole("tab", { name: "R1", exact: true }).click();
  const topology = page.locator("#active-topology");
  await topology.getByRole("button", { name: "alpha", exact: true }).click();
  const drawer = page.locator("#component-drawer-content");
  const only = drawer.locator("[data-vuln-id]");
  await expect(only).toHaveCount(1);
  await expect(only).toHaveAttribute("aria-expanded", "true");
  await expect(drawer.getByText("Only one", { exact: true })).toBeVisible();

  // Closed by the reader, it stays closed across a language change …
  await only.click();
  await expect(only).toHaveAttribute("aria-expanded", "false");
  await expect(drawer.getByText("Only one", { exact: true })).toBeHidden();
  await page.locator("#lang-zh").click();
  await expect(drawer.locator("[data-vuln-id]")).toHaveAttribute("aria-expanded", "false");
  await page.locator("#lang-en").click();

  // … two findings: both collapsed.
  await topology.getByRole("button", { name: "beta", exact: true }).click();
  await expect(drawer.locator("[data-vuln-id]")).toHaveCount(2);
  await expect(drawer.locator("[data-vuln-id][aria-expanded='true']")).toHaveCount(0);
  await expect(drawer.getByText("First", { exact: true })).toBeHidden();

  // … and loading the single finding again shows it open again.
  await topology.getByRole("button", { name: "alpha", exact: true }).click();
  await expect(drawer.locator("[data-vuln-id]")).toHaveCount(1);
  await expect(drawer.locator("[data-vuln-id]")).toHaveAttribute("aria-expanded", "true");

  // The centred dialog (opened from a search result) follows the same rule.
  await page.locator("#search-input").fill("alpha");
  await page.locator("#search-results").getByRole("button", { name: /alpha.*R1/ }).first().click();
  const dialog = page.locator("#component-modal-content");
  await expect(dialog.locator("[data-vuln-id]")).toHaveCount(1);
  await expect(dialog.locator("[data-vuln-id]")).toHaveAttribute("aria-expanded", "true");
  await expect(dialog.getByText("Only one", { exact: true })).toBeVisible();
});

test("details opened from the import preview hide the preview and return to it with the name kept", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Preview details");
  await openPreview(page, sbom("preview-lib", "1.0.0"));
  await page.locator("#sbom-version-input").fill("Typed name");
  const previewDialog = page.locator("#sbom-modal");
  const component = page.locator("#sbom-preview-summary").getByRole("button", { name: "preview-lib" });
  await component.click();
  const details = page.getByRole("dialog", { name: "Component details for preview-lib" });
  await expect(details).toBeVisible();
  // Opened from the preview, the title names the chosen file instead of a version (A4d).
  await expect(details).toHaveAccessibleName("Component details for preview-lib (Preview: preview-lib.json · 1.0.0)");
  await expect(previewDialog).toBeHidden();
  await details.getByRole("button", { name: "Back to preview results" }).click();
  await expect(details).toBeHidden();
  await expect(previewDialog).toBeVisible();
  await expect(page.locator("#sbom-version-input")).toHaveValue("Typed name");
  await expect(component).toBeFocused();
  // The close button returns the same way.
  await component.click();
  await expect(previewDialog).toBeHidden();
  await details.getByRole("button", { name: "Close" }).click();
  await expect(previewDialog).toBeVisible();
  await expect(component).toBeFocused();
});

test("compares versions in one table with filter pills, per-side values and its states", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Compare table");
  await upload(page, sbom("table-fixture", "1.0.0"), "Before");
  const panel = page.locator("#panel-diff");
  const status = page.locator("#diff-status");

  // One version: compare and swap are off, the card says why.
  await page.locator("#main-tab-diff").click();
  await expect(page.locator("#diff-result")).toHaveText("At least two versions are needed to compare.");
  await expect(status).toHaveText("At least two versions are needed to compare.");
  await expect(page.locator("#diff-compare-btn")).toBeDisabled();
  await expect(page.locator("#diff-swap-btn")).toBeDisabled();
  await expect(page.locator("#diff-select-a")).toHaveValue("Before");
  await expect(page.locator("#diff-select-b")).toHaveValue("Before");
  await page.locator("#main-tab-analysis").click();
  await upload(page, sbom("table-fixture", "2.0.0"), "After");

  // A failed version list offers 重試 in this view.
  let failures = 1;
  await page.route("**/projects/*/versions", route => failures-- > 0 ? route.fulfill({ status: 503 }) : route.continue());
  await page.locator("#main-tab-diff").click();
  const retry = panel.getByRole("button", { name: "Retry" });
  await expect(status).toHaveText("Could not load versions. Reopen Compare Versions and try again.");
  await retry.click();
  await expect(page.locator("#diff-select-a")).toBeFocused();
  await expect(page.locator("#diff-compare-btn")).toBeEnabled();
  await expect(retry).toHaveCount(0);
  // B (after) starts on the newest version, A (before) on the one before it.
  await expect(page.locator("#diff-select-a")).toHaveValue("Before");
  await expect(page.locator("#diff-select-b")).toHaveValue("After");

  // Same version on both sides: swap is off, compare explains.
  await page.locator("#diff-select-a").selectOption("After");
  await page.locator("#diff-select-b").selectOption("After");
  await expect(page.locator("#diff-swap-btn")).toBeDisabled();
  await page.locator("#diff-select-a").selectOption("Before");
  await expect(page.locator("#diff-swap-btn")).toBeEnabled();

  // A crafted result, sent in a scrambled order.
  const requests = [];
  await page.route("**/projects/*/diff?*", route => {
    requests.push(route.request().url());
    return route.fulfill({ json: { data: { by_level: {
      1: { added: [{ name: "minimist", version_b: "1.2.5", vulns_b: 1, max_cvss_b: "9.8", max_epss_b: "0.944", max_lev_b: "0.88", has_vuln: true }],
           removed: [{ name: "moment", version_a: "2.29.1", vulns_a: 2, max_cvss_a: "5.3", max_epss_a: "0.015", max_lev_a: "0.032", has_vuln: true }],
           changed: [], total_vulns_a: 4, total_vulns_b: 2 },
      0: { added: [{ name: "lodash", version_b: "4.17.20", vulns_b: 4, max_cvss_b: "9.1", has_vuln: true }],
           removed: [],
           changed: [{ name: "axios", version_a: "1.5.1", version_b: "1.6.0", vulns_a: 4, vulns_b: 0, max_cvss_a: "7.5", max_epss_a: "0.084", max_lev_a: "0.12", has_vuln: true, has_vuln_dep: true }],
           total_vulns_a: 4, total_vulns_b: 5 },
    } } } });
  });
  await page.locator("#diff-compare-btn").click();
  await expect(status).toHaveText("Showing 2 additions, 1 removals, 1 changes");
  const region = page.getByRole("region", { name: "Version comparison: Before → After" });
  await expect(region).toHaveAttribute("tabindex", "0");
  const table = region.getByRole("table");
  await expect(table.getByRole("columnheader")).toHaveText(["Change", "Component", "Version", "Vulnerabilities", "Max CVSS", "Max EPSS", "Max LEV"]);
  await expect(page.locator("#diff-label-a")).toHaveText("Older version");
  await expect(page.locator("#diff-label-b")).toHaveText("Newer version");
  await expect(page.getByRole("button", { name: "Swap versions", exact: true })).toHaveAttribute("title", "Swap versions");
  const rows = table.locator("tbody tr");
  await expect(rows).toHaveText([
    /Root Level\s*Vulnerabilities: 4 → 5/,
    /Changed\s*axios\s*Vulnerable dependency\s*1\.5\.1→1\.6\.0\s*4 → 0\s*7\.5 → —\s*8\.40% → —\s*12\.00% → —\s*$/,
    /Added\s*lodash\s*Known vulnerability\s*4\.17\.20\s*4\s*9\.1\s*Critical\s*No data\s*No data/,
    /Level 1\s*Vulnerabilities: 4 → 2/,
    /Removed\s*moment\s*Known vulnerability\s*2\.29\.1\s*2\s*5\.3\s*1\.50%\s*3\.20%/,
    /Added\s*minimist\s*Known vulnerability\s*1\.2\.5\s*1\s*9\.8\s*Critical\s*94\.40%\s*88\.00%/,
  ]);
  await expect(page.locator("#breadcrumb")).toContainText("Before → After");

  // Pills: one Tab stop, arrows move, the table follows without a request.
  const all = page.getByRole("radio", { name: "All (4)" });
  await expect(all).toBeChecked();
  await all.focus();
  await page.keyboard.press("ArrowRight");
  await expect(page.getByRole("radio", { name: "Added (2)" })).toBeChecked();
  await expect(rows).toHaveText([/Root Level/, /lodash/, /Level 1/, /minimist/]);
  await page.keyboard.press("ArrowRight");
  await expect(rows).toHaveText([/Level 1/, /moment/]);
  await page.keyboard.press("ArrowRight");
  await expect(rows).toHaveText([/Root Level/, /axios/]);
  expect(requests).toHaveLength(1);

  // Translation keeps the filter; the details open from a version link.
  await page.locator("#lang-zh").click();
  await expect(page.getByRole("radio", { name: "變更 (1 項)" })).toBeChecked();
  const regionZh = page.getByRole("region", { name: "版本比對：Before → After" });
  await expect(regionZh.locator("tbody tr")).toHaveText([/直接使用之元件\s*漏洞：4 → 5/, /變更\s*axios/]);
  await expect(page.locator("#diff-compare-btn")).toHaveText("比對版本");
  // The swap button shows its icon only; its name is read out and shown as a tooltip.
  await expect(page.locator("#diff-label-a")).toHaveText("舊版本");
  await expect(page.locator("#diff-label-b")).toHaveText("新版本");
  const swapZh = page.getByRole("button", { name: "交換新舊版本", exact: true });
  await expect(swapZh).toHaveText("");
  await expect(swapZh).toHaveAttribute("title", "交換新舊版本");
  expect(Math.round((await swapZh.boundingBox()).width)).toBe(36);
  const link = regionZh.getByRole("button", { name: /^1\.6\.0 — SBOM After 的元件 axios$/ });
  await link.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog", { name: /元件詳細資訊/ });
  await expect(dialog).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(link).toBeFocused();

  // A new comparison resets the filter; a failed one shows the service's text.
  await page.unroute("**/projects/*/diff?*");
  await page.route("**/projects/*/diff?*", route => route.fulfill({ status: 500, json: { error: "internal detail" } }));
  await page.locator("#diff-compare-btn").click();
  const alert = panel.getByRole("alert");
  await expect(alert).toHaveText("internal detail");
  await expect(page.locator("#diff-table")).toBeHidden();
  await page.unroute("**/projects/*/diff?*");
  await page.locator("#diff-compare-btn").click();
  await expect(status).not.toHaveText("載入中...");
  await expect(page.getByRole("radio", { name: /^全部/ })).toBeChecked();
});

// A comparison as the current service sends it: whole-SBOM totals, per-side
// flags (left out when false), change reasons, withheld maxima and the version
// actually used. The rows are those of the design's state table.
const SIDED_DIFF = { data: {
  total_vulns_a: 11, total_vulns_b: 9,
  severity_counts_a: { critical: 1, high: 3, medium: 4, low: 2, none: 0, unknown: 1 },
  severity_counts_b: { critical: 2, high: 2, medium: 3, low: 1, none: 0, unknown: 1 },
  by_level: {
    0: { total_vulns_a: 6, total_vulns_b: 7, removed: [],
         changed: [
           { name: "axios", version_a: "1.5.1", version_b: "1.6.0", vulns_a: 4, vulns_b: 1, has_vuln: true, has_vuln_a: true, has_vuln_b: true,
             change_reasons: ["version", "vuln_count", "vuln_risk"], max_cvss_a: "7.5", max_cvss_b: "5.3", max_epss_a: "0.084", max_epss_b: "0.012",
             max_lev_partial_a: true, max_lev_partial_b: true },
           { name: "qs", version_a: "6.11.0", version_b: "6.11.0", vulns_a: 2, vulns_b: 2, has_vuln: true, has_vuln_a: true, has_vuln_b: true,
             change_reasons: ["level"], max_cvss_a: "7.5", max_cvss_b: "7.5", max_epss_a: "0.0042", max_epss_b: "0.0042",
             max_lev_partial_a: true, max_lev_partial_b: true },
         ],
         added: [{ name: "lodash", version_b: "4.17.20", vulns_b: 4, has_vuln: true, has_vuln_b: true, max_cvss_b: "9.1",
                   max_epss_partial_b: true, max_lev_partial_b: true }] },
    1: { total_vulns_a: 5, total_vulns_b: 2,
         removed: [{ name: "moment", version_a: "2.29.1", vulns_a: 2, has_vuln: true, has_vuln_a: true, has_vuln_dep: true, has_vuln_dep_a: true,
                     max_cvss_a: "5.3", max_epss_a: "0.015", max_lev_partial_a: true }],
         changed: [
           { name: "follow-redirects", version_a: "1.15.2", version_b: "1.15.3", vulns_a: 2, vulns_b: 1, has_vuln: true, has_vuln_a: true, has_vuln_b: true,
             change_reasons: ["version", "vuln_count"], max_cvss_a: "6.5", max_cvss_b: "3.7", max_epss_a: "0.042",
             max_lev_partial_a: true, max_lev_partial_b: true },
           { name: "semver", version_a: "7.5.2", version_b: "7.5.2", vulns_a: 1, has_vuln: true, has_vuln_a: true, has_vuln_dep: true, has_vuln_dep_a: true,
             change_reasons: ["vuln_count", "vuln_dep", "vuln_risk"], max_cvss_a: "7.5", max_epss_a: "0.0042", max_lev_partial_a: true },
         ],
         added: [{ name: "acme-build-utils", version_b: "UNKNOWN", effective_version_b: "0.0.8", vulns_b: 1, has_vuln: true, has_vuln_b: true,
                   max_cvss_b: "5.3", max_epss_b: "0.012", max_lev_partial_b: true }] },
  },
} };

test("compare shows the whole-SBOM summary, side-B markers, change reasons, undetermined maxima and the version used", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Compare sides");
  await upload(page, sbom("sides-fixture", "1.0.0"), "v1.1.0");
  await upload(page, sbom("sides-fixture", "2.0.0"), "v1.2.0");
  await page.route("**/projects/*/diff?*", route => route.fulfill({ json: SIDED_DIFF }));
  await page.locator("#main-tab-diff").click();
  await page.locator("#diff-select-a").selectOption("v1.1.0");
  await page.locator("#diff-select-b").selectOption("v1.2.0");
  await page.locator("#diff-compare-btn").click();

  // The summary sits between the version selects and the pills.
  const whole = page.locator("#diff-result .diff-whole");
  await expect(whole).toHaveText(/^\s*Whole SBOM\s*Total vulnerabilities: 11 → 9\s*Critical\s*1 → 2\s*High\s*3 → 2\s*Medium\s*4 → 3\s*Low\s*2 → 1\s*None\s*0 → 0\s*Unknown\s*1 → 1\s*$/);
  await expect(whole.locator(".severity-marker")).toHaveText(["Critical", "High", "Medium", "Low", "None", "Unknown"]);
  const order = await page.locator("#panel-diff").evaluate(panel =>
    [".diff-controls", ".diff-whole", ".diff-filter"].map(sel => panel.querySelector(sel).getBoundingClientRect().top));
  expect(order[0]).toBeLessThan(order[1]);
  expect(order[1]).toBeLessThan(order[2]);
  await expect(page.locator("#diff-result .diff-summary")).toHaveText("Showing 2 additions, 1 removals, 4 changes");
  await expect(page.locator("#diff-status")).toHaveText("Showing 2 additions, 1 removals, 4 changes");

  const rows = page.locator("#diff-table tbody tr");
  await expect(rows).toHaveText([
    /^\s*Root Level\s*Vulnerabilities: 6 → 7\s*$/,
    /^\s*~ Changed\s*axios\s*Known vulnerability\s*1\.5\.1→1\.6\.0\s*4 → 1\s*7\.5 → 5\.3\s*Medium\s*8\.40% → 1\.20%\s*Undetermined\s*$/,
    /^\s*~ Changed\s*qs\s*Known vulnerability\s*Why changed: dependency level changed\s*6\.11\.0→6\.11\.0\s*2\s*7\.5\s*High\s*0\.42%\s*Undetermined\s*$/,
    /^\s*\+ Added\s*lodash\s*Known vulnerability\s*4\.17\.20\s*4\s*9\.1\s*Critical\s*Undetermined\s*Undetermined\s*$/,
    /^\s*Level 1\s*Vulnerabilities: 5 → 2\s*$/,
    /^\s*− Removed\s*moment\s*2\.29\.1\s*2\s*5\.3\s*1\.50%\s*Undetermined\s*$/,
    /^\s*~ Changed\s*follow-redirects\s*Known vulnerability\s*1\.15\.2→1\.15\.3\s*2 → 1\s*6\.5 → 3\.7\s*Low\s*4\.20% → No data\s*Undetermined\s*$/,
    /^\s*~ Changed\s*semver\s*Why changed: vulnerability count changed, vulnerable dependencies changed, risk data changed\s*7\.5\.2→7\.5\.2\s*1 → 0\s*7\.5 → —\s*0\.42% → —\s*Undetermined → —\s*$/,
    /^\s*\+ Added\s*acme-build-utils\s*Known vulnerability\s*0\.0\.8\s*Declared as UNKNOWN\s*1\s*5\.3\s*Medium\s*1\.20%\s*Undetermined\s*$/,
  ]);
  // The side without findings reads "—", muted like a removed row's values.
  const semver = rows.filter({ hasText: "semver" });
  const dashes = semver.locator(".diff-value-missing").filter({ hasText: /^—$/ });
  await expect(dashes).toHaveCount(3);
  const muted = await dashes.evaluateAll(els => els.map(el => getComputedStyle(el).color));
  const removedColour = await rows.filter({ hasText: "moment" }).locator(".diff-number").first().evaluate(el => getComputedStyle(el).color);
  expect(muted).toEqual([removedColour, removedColour, removedColour]);
  // The version actually used opens the details; its name says the version shown.
  await expect(page.getByRole("button", { name: "0.0.8 — acme-build-utils in SBOM v1.2.0" })).toBeVisible();

  // Language switch: every new text follows.
  await page.locator("#lang-zh").click();
  await expect(whole).toHaveText(/^\s*整份 SBOM\s*總漏洞數：11 → 9\s*重大\s*1 → 2\s*高\s*3 → 2\s*中\s*4 → 3\s*低\s*2 → 1\s*無\s*0 → 0\s*未知\s*1 → 1\s*$/);
  await expect(rows.filter({ hasText: "semver" })).toContainText("變更原因：漏洞數改變、相依元件的漏洞狀態改變、弱點風險資料改變");
  await expect(rows.filter({ hasText: "qs" })).toContainText(/具有已知漏洞\s*變更原因：相依層級改變/);
  await expect(rows.filter({ hasText: "lodash" })).toHaveText(/無法確定\s*無法確定\s*$/);
  await expect(rows.filter({ hasText: "follow-redirects" })).toContainText("4.20% → 無資料");
  await expect(rows.filter({ hasText: "acme-build-utils" })).toContainText(/0\.0\.8\s*宣告為 UNKNOWN/);
  await expect(page.locator("#diff-table")).not.toContainText(/無完整資料|Incomplete|僅有下限/);

  // Widths: no sideways scroll of the page; the table scrolls in its region;
  // on a phone the summary stacks with the six levels in two columns.
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  for (const lang of ["zh", "en"]) {
    if (lang === "en") await page.locator("#lang-en").click();
    for (const width of [1024, 390, 320]) {
      await page.setViewportSize({ width, height: 900 });
      await expect(whole).toBeVisible();
      expect(await overflow(), `compare ${lang} at ${width}`).toBeLessThanOrEqual(0);
      expect(await page.locator("#diff-table").evaluate(table => Array.from(table.querySelectorAll("th, td"))
        .filter(cell => cell.scrollWidth > cell.clientWidth).map(cell => cell.textContent.trim())), `cells ${lang} at ${width}`).toEqual([]);
      const lefts = await whole.locator("li").evaluateAll(items => items.map(li => Math.round(li.getBoundingClientRect().left)));
      const card = await page.locator(".diff-card").boundingBox();
      const box = await whole.boundingBox();
      expect(box.x + box.width, `summary inside the card, ${lang} at ${width}`).toBeLessThanOrEqual(card.x + card.width);
      if (width < 640) {
        expect(new Set(lefts).size, `two columns, ${lang} at ${width}`).toBe(2);
        const total = await whole.locator(".diff-whole-total").boundingBox();
        const first = await whole.locator("li").first().boundingBox();
        expect(first.y).toBeGreaterThanOrEqual(total.y + total.height);
      } else {
        expect(new Set(lefts).size, `one line, ${lang} at ${width}`).toBe(6);
      }
    }
    // The language buttons are in the expanded sidebar (the rail has a menu).
    await page.setViewportSize({ width: 1280, height: 900 });
  }

  // No row differs: the whole-SBOM summary stays above the message.
  await page.unroute("**/projects/*/diff?*");
  await page.route("**/projects/*/diff?*", route => route.fulfill({ json: { data: { ...SIDED_DIFF.data, by_level: {} } } }));
  await page.locator("#diff-compare-btn").click();
  await expect(page.locator("#diff-result .status-msg")).toHaveText("These two versions have no differences.");
  await expect(whole).toContainText("Total vulnerabilities: 11 → 9");
  await expect(page.locator("#diff-table")).toBeEmpty();
});

test("compare against saved versions: totals match both previews and a component fixed in B has no marker", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Compare saved");
  // A: app-lib uses fixture-remediation 1.0.0 (three findings); B: fixture-remediation
  // 1.3.0 (one finding) is used directly, so app-lib no longer has a vulnerable
  // dependency although its version stayed; left-pad's declared version is a placeholder.
  const before = cyclonedx("before.json", [
    { type: "library", name: "app-lib", version: "2.0.0", "bom-ref": "app-lib", purl: "pkg:npm/app-lib@2.0.0" },
    { type: "library", name: "fixture-remediation", version: "1.0.0", "bom-ref": "fixture-remediation", purl: "pkg:npm/fixture-remediation@1.0.0" },
    { type: "library", name: "left-pad", version: "1.3.0", "bom-ref": "left-pad", purl: "pkg:npm/left-pad@1.3.0" },
  ], [
    { ref: "root", dependsOn: ["app-lib", "left-pad"] },
    { ref: "app-lib", dependsOn: ["fixture-remediation"] },
    { ref: "fixture-remediation", dependsOn: [] },
    { ref: "left-pad", dependsOn: [] },
  ]);
  const after = cyclonedx("after.json", [
    { type: "library", name: "app-lib", version: "2.0.0", "bom-ref": "app-lib", purl: "pkg:npm/app-lib@2.0.0" },
    { type: "library", name: "fixture-remediation", version: "1.3.0", "bom-ref": "fixture-remediation", purl: "pkg:npm/fixture-remediation@1.3.0" },
    { type: "library", name: "left-pad", version: "UNKNOWN", "bom-ref": "left-pad", purl: "pkg:npm/left-pad@1.3.0" },
  ]);
  const summaries = [];
  for (const [file, version] of [[before, "Before"], [after, "After"]]) {
    const preview = page.waitForResponse(response => new URL(response.url()).pathname.endsWith("/sboms/preview"));
    await openPreview(page, file, 3);
    summaries.push((await (await preview).json()).data.summary);
    await savePreview(page, version);
  }
  const [a, b] = summaries;
  expect(a.vuln_count).toBeGreaterThan(b.vuln_count);
  await page.locator("#main-tab-diff").click();
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("After");
  await page.locator("#diff-compare-btn").click();
  const levels = ["critical", "high", "medium", "low", "none", "unknown"];
  const names = ["Critical", "High", "Medium", "Low", "None", "Unknown"];
  await expect(page.locator("#diff-result .diff-whole")).toHaveText(new RegExp(`^\\s*Whole SBOM\\s*Total vulnerabilities: ${a.vuln_count} → ${b.vuln_count}\\s*` +
    levels.map((level, i) => `${names[i]}\\s*${a.severity_counts[level]} → ${b.severity_counts[level]}`).join("\\s*") + "\\s*$"));
  const rows = page.locator("#diff-table .diff-row");
  const appLib = rows.filter({ hasText: "app-lib" });
  await expect(appLib).toHaveText(/^\s*~ Changed\s*app-lib\s*Why changed: vulnerable dependencies changed\s*2\.0\.0→2\.0\.0/);
  await expect(appLib.locator(".diff-marker")).toHaveCount(0);
  const fixture = rows.filter({ hasText: "fixture-remediation" });
  await expect(fixture.locator(".diff-marker")).toHaveText(["Known vulnerability"]);
  await expect(fixture.locator(".diff-reasons")).toHaveCount(0);
  await expect(fixture).toContainText("3 → 1");
  await expect(rows.filter({ hasText: "left-pad" })).toHaveText(/left-pad\s*1\.3\.0→1\.3\.0\s*B declared as UNKNOWN/);
  await page.locator("#lang-zh").click();
  await expect(page.locator("#diff-result .diff-whole")).toContainText(`總漏洞數：${a.vuln_count} → ${b.vuln_count}`);
  await expect(appLib).toContainText("變更原因：相依元件的漏洞狀態改變");
  await expect(rows.filter({ hasText: "left-pad" })).toContainText("B 宣告為 UNKNOWN");
});

test("search panel groups results by category in a fixed order, with its states, keyboard and details", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Search panel");
  await upload(page, sbom("alpha-lib", "1.0.0"), "R1");

  // The service sends hits in no fixed order; identifiers are not always CVEs.
  const hit = (extra) => ({ level: 1, has_vuln: false, has_vuln_dep: false, vuln_count: 0, ...extra });
  const results = [
    hit({ sbom: "R1", component: "alpha-lib", version: "1.0.0", match_type: "component" }),
    hit({ sbom: "R1", component: "alpha-lib", version: "1.0.0", match_type: "vuln", vuln_id: "GHSA-aaaa-bbbb-cccc", cvss_score: "5.0", vuln_summary: "Middle", has_vuln: true, vuln_count: 1 }),
    hit({ sbom: "R2", component: "beta", version: "2.0.0", match_type: "vuln", vuln_id: "MAL-2024-1", vuln_summary: "Malicious package", has_vuln: true, vuln_count: 1, level: 0 }),
    hit({ sbom: "R1", component: "gamma", version: "3.0.0", match_type: "vuln", vuln_id: "CVE-2024-0001", cvss_score: "9.8", has_vuln: true, vuln_count: 1 }),
    hit({ sbom: "R2", component: "alpha-lib-extra", version: "4.0.0", match_type: "component", vuln_count: 3, has_vuln_dep: true }),
  ];
  let reply = route => route.fulfill({ json: { data: { query: "alpha", results, total: results.length } } });
  let release;
  const held = new Promise(resolve => { release = resolve; });
  let first = true;
  await page.route("**/projects/*/search?*", async route => {
    if (first) {
      first = false;
      await held;
    }
    await reply(route);
  });

  const input = page.locator("#search-input");
  const status = page.locator("#search-status");
  const popover = page.locator("#search-popover");
  await input.fill("alpha");
  await expect(status).toHaveText("Searching…");
  await expect(popover).toBeVisible();
  // Esc that cancels an input-method composition leaves the query alone.
  await input.evaluate(el => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", isComposing: true, bubbles: true, cancelable: true })));
  await expect(input).toHaveValue("alpha");
  release();
  await expect(status).toHaveText("Search results: 5");
  const rows = page.locator("#search-results .search-row");
  await expect(rows).toHaveText([
    /^\s*\[Vulnerability\]\s*gamma 3\.0\.0\s*Level 1\s*Version: R1\s*Known vulnerability\s*CVE-2024-0001 · CVSS 9\.8\s*$/,
    /^\s*\[Vulnerability\]\s*alpha-lib 1\.0\.0\s*Level 1\s*Version: R1\s*Known vulnerability\s*GHSA-aaaa-bbbb-cccc · CVSS 5\.0 · Middle\s*$/,
    /^\s*\[Vulnerability\]\s*beta 2\.0\.0\s*Root Level\s*Version: R2\s*Known vulnerability\s*MAL-2024-1 · Malicious package\s*$/,
    /^\s*\[Component\]\s*alpha-lib-extra 4\.0\.0\s*Level 1\s*Version: R2\s*Vulnerable dependency\s*3 vulnerabilities\s*$/,
    /^\s*\[Component\]\s*alpha-lib 1\.0\.0\s*Level 1\s*Version: R1\s*0 vulnerabilities\s*$/,
  ]);
  await expect(page.locator("#search-results .search-type")).not.toContainText(["CVE"]);

  // Pills filter the loaded result in the browser; the count line keeps the total.
  const components = page.getByRole("radio", { name: "Components (2)" });
  await expect(page.getByRole("radio", { name: "All (5)" })).toBeChecked();
  await expect(page.getByRole("radio", { name: "Vulnerabilities (3)" })).not.toBeChecked();
  // The radios are drawn by their labels; a pointer chooses through the label.
  await components.locator("..").click();
  await expect(components).toBeChecked();
  await expect(rows).toHaveText([/alpha-lib-extra/, /alpha-lib 1\.0\.0/]);
  await expect(status).toHaveText("Search results: 5");
  // Arrow keys move between the pills; focus stays on the pill.
  await components.focus();
  await page.keyboard.press("ArrowRight");
  const vulnerabilities = page.getByRole("radio", { name: "Vulnerabilities (3)" });
  await expect(vulnerabilities).toBeChecked();
  await expect(vulnerabilities).toBeFocused();
  await expect(rows).toHaveCount(3);
  await page.getByRole("radio", { name: "All (5)" }).locator("..").click();
  await expect(rows).toHaveCount(5);

  // From the field into the rows and back.
  await input.focus();
  await page.keyboard.press("ArrowDown");
  await expect(rows.nth(0)).toBeFocused();
  await page.keyboard.press("ArrowDown");
  await expect(rows.nth(1)).toBeFocused();
  await page.keyboard.press("End");
  await expect(rows.nth(4)).toBeFocused();
  await page.keyboard.press("Home");
  await page.keyboard.press("ArrowUp");
  await expect(input).toBeFocused();

  // Leaving the search area with the keyboard collapses the panel and keeps the query.
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("End");
  await page.keyboard.press("Tab");
  await expect(popover).toBeHidden();
  await expect(input).toHaveValue("alpha");
  await input.focus();
  await expect(popover).toBeVisible();
  await page.keyboard.press("Shift+Tab");
  await expect(popover).toBeHidden();
  await input.focus();
  await expect(popover).toBeVisible();

  // Details from a row: the panel steps aside and comes back with focus on that row.
  const row = rows.filter({ hasText: /\[Component\]\s*alpha-lib 1\.0\.0/ });
  await row.focus();
  await page.keyboard.press("Enter");
  const details = page.getByRole("dialog", { name: /Component details.*alpha-lib/ });
  await expect(details).toBeVisible();
  // The centred dialog names the SBOM version and the component version, like the drawer (A5b).
  await expect(details).toHaveAccessibleName("Component details for alpha-lib (Version: R1 · 1.0.0)");
  await expect(popover).toBeHidden();
  await page.keyboard.press("Escape");
  await expect(details).toBeHidden();
  await expect(popover).toBeVisible();
  await expect(row).toBeFocused();

  // Esc in a row clears the query and the results; focus stays in the field.
  await page.keyboard.press("Escape");
  await expect(input).toHaveValue("");
  await expect(input).toBeFocused();
  await expect(popover).toBeHidden();
  await expect(status).toBeEmpty();

  // Failure with 「重試」, then no result.
  reply = route => route.fulfill({ status: 500 });
  await input.fill("alpha");
  await expect(status).toHaveText("Could not complete the search. Please try again.");
  const retry = page.getByRole("button", { name: "Retry" });
  await expect(retry).toBeVisible();
  // The language buttons are outside the search area: pressing them collapses the panel.
  await page.locator("#lang-zh").click();
  await expect(status).toHaveText("無法完成搜尋，請再試一次。");
  await input.focus();
  await expect(page.getByRole("button", { name: "重試" })).toBeVisible();
  await page.locator("#lang-en").click();
  await input.focus();
  reply = route => route.fulfill({ json: { data: { query: "alpha", results, total: results.length } } });
  await retry.click();
  await expect(status).toHaveText("Search results: 5");
  await expect(input).toBeFocused();
  await expect(retry).toBeHidden();
  reply = route => route.fulfill({ json: { data: { query: "zzz", results: [], total: 0 } } });
  await input.fill("zzz");
  await expect(status).toHaveText("No results found.");
  await expect(rows).toHaveCount(0);
  await expect(page.locator("#search-filter")).toBeEmpty();
});

test("import dialog shows the supported formats, the full file name, six severity counts and designed errors", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Import dialog");
  await showHistory(page);
  const trigger = page.locator("#select-sbom-btn");
  const dialog = page.locator("#sbom-modal");
  const pick = page.locator("#sbom-pick-file-btn");
  const step1Error = page.locator("#sbom-modal-step1-error");

  // Step 1: formats under the file row; the header close button returns focus.
  await trigger.click();
  await expect(dialog.getByText("Supports CycloneDX and SPDX JSON.")).toBeVisible();
  await expect(pick).toHaveAccessibleDescription("Supports CycloneDX and SPDX JSON.");
  await page.locator("#sbom-modal-step1").getByRole("button", { name: "Close" }).click();
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  // A failed preview without the service's text: the sentence for its status.
  const file = { ...sbom("fixture-remediation", "1.0.0"), name: "fixture-remediation.cdx.json" };
  const cases = [
    [400, "Could not read this file. Choose a CycloneDX or SPDX JSON SBOM."],
    [413, "The file is larger than the upload limit. Choose a smaller file."],
    [502, "Could not complete the vulnerability scan. The vulnerability data service may be unavailable; try again later."],
    [500, "Could not preview the SBOM. Please try again."],
  ];
  await trigger.click();
  await page.locator("#sbom-file-input").setInputFiles(file);
  for (const [status, text] of cases) {
    await page.route("**/sboms/preview", route => route.fulfill({ status }), { times: 1 });
    await page.locator("#sbom-modal-preview-btn").click();
    await expect(step1Error).toHaveText(text);
  }
  // With the service's text and no code, that text (whatever the interface language).
  await page.route("**/sboms/preview", route => route.fulfill({ status: 400, json: { error: "XML-formatted SBOM is currently not supported" } }), { times: 1 });
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(step1Error).toHaveText("XML-formatted SBOM is currently not supported");
  // The pressed button was disabled meanwhile; it has focus again, not the page.
  await expect(page.locator("#sbom-modal-preview-btn")).toBeFocused();

  // While a preview runs, another file cannot be chosen.
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/sboms/preview", async route => {
    await held;
    await route.continue();
  }, { times: 1 });
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(pick).toBeDisabled();
  await expect(page.locator("#sbom-modal-preview-btn")).toHaveText("Preparing preview…");
  release();

  // Step 2: the whole file name and the six levels (counted from the listed findings).
  await expect(page.locator("#sbom-preview-title")).toHaveText("Preview results — fixture-remediation.cdx.json");
  const summary = page.locator("#sbom-preview-summary .sbom-summary");
  await expect(summary).toContainText("Components: 1");
  await expect(summary).toContainText("Vulnerabilities: 3");
  await expect(page.getByRole("list", { name: "Findings by severity" }).getByRole("listitem"))
    .toHaveText([/Critical\s+1/, /High\s+0/, /Medium\s+0/, /Low\s+1/, /None\s+0/, /Unknown\s+1/]);

  // A blank name: the error under the field replaces the hint.
  const versionInput = page.locator("#sbom-version-input");
  const step2Error = page.locator("#sbom-modal-step2-error");
  const commit = page.locator("#sbom-modal-commit-btn");
  await commit.click();
  await expect(step2Error).toHaveText("Enter a version name.");
  await expect(versionInput).toHaveAttribute("aria-invalid", "true");
  await expect(page.locator("#sbom-version-hint")).toBeHidden();

  // Enter while an input method composes the name confirms the candidate; it
  // does not create the version.
  let created = 0;
  const countCreate = request => { if (request.method() === "POST" && new URL(request.url()).pathname.endsWith("/sboms")) created++; };
  page.on("request", countCreate);
  await versionInput.fill("ㄅㄢ");
  await versionInput.evaluate(el => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", isComposing: true, bubbles: true, cancelable: true })));
  await versionInput.evaluate(el => el.dispatchEvent(new KeyboardEvent("keydown", { key: "Enter", keyCode: 229, bubbles: true, cancelable: true })));
  await expect(page.locator("#sbom-modal")).toBeVisible();
  await expect(commit).toHaveText("Save version");
  expect(created).toBe(0);
  page.off("request", countCreate);

  // A 409 without a code shows the service's sentence.
  await versionInput.fill("Taken");
  await page.route("**/projects/*/sboms", route => route.fulfill({ status: 409, json: { error: "版本「Taken」已存在" } }), { times: 1 });
  await commit.click();
  await expect(step2Error).toHaveText("版本「Taken」已存在");
  // The pressed button was disabled while saving; focus is in the name field,
  // as after a failed submit in the other dialogs.
  await expect(versionInput).toBeFocused();
  await expect(versionInput).toHaveAttribute("aria-invalid", "false");
  await expect(commit).toBeEnabled();

  // While saving, 「返回」 is disabled; a rejected preview token locks saving until
  // a new preview, with the service's text.
  let releaseSave;
  const saving = new Promise(resolve => { releaseSave = resolve; });
  await page.route("**/projects/*/sboms", async route => {
    await saving;
    await route.fulfill({ status: 400, json: { error: "invalid preview token; preview the SBOM again" } });
  }, { times: 1 });
  await commit.click();
  await expect(page.locator("#sbom-modal-back-btn")).toBeDisabled();
  await expect(commit).toHaveText("Saving…");
  releaseSave();
  await expect(step2Error).toHaveText("invalid preview token; preview the SBOM again");
  await expect(commit).toBeDisabled();
  await expect(page.locator("#sbom-modal-back-btn")).toBeEnabled();
  await expect(versionInput).toBeFocused();

  // Back to step 1 and a fresh preview, saved for real.
  await page.locator("#sbom-modal-back-btn").click();
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(versionInput).toBeFocused();
  await savePreview(page, "First");
  await expect(dialog).toBeHidden();

  // The same content again: a warning under the hint, saving disabled.
  await openPreview(page, file);
  await expect(page.locator("#sbom-duplicate-warning")).toHaveText("This file already exists in version First. Go back and choose another file.");
  await expect(page.locator("#sbom-version-hint")).toHaveText("Enter a version name, for example v1.0.0.");
  await expect(commit).toBeDisabled();
  await expect(versionInput).toHaveAccessibleDescription(/already exists in version First/);
});

// The service sends a stable code with every error: the interface shows its
// sentence in the interface language (409 = a name in use OR the same file;
// 400 = what is wrong with the file), and a language switch re-translates it.
// The dialogs are modal, so the language buttons behind them are pressed by script.
async function switchLanguageBehindDialog(page, code) {
  await page.locator(`#lang-${code}`).evaluate(button => button.click());
}

test("failed requests show the sentence for the service's code in the interface language", async ({ page, request, service }) => {
  await page.goto(service.url);
  await page.locator("#lang-zh").click();
  const project = await createProject(page, "Shop");
  const name = page.locator("#project-name-input");
  const nameError = page.locator("#project-name-error");

  // A project name in use: the field is marked and focused.
  await projectMenuAction(page, "新增專案");
  await name.fill("Shop");
  await page.locator("#project-name-submit").click();
  await expect(nameError).toHaveText("專案「Shop」已存在，請改用其他名稱。");
  await expect(name).toHaveAttribute("aria-invalid", "true");
  await expect(name).toBeFocused();
  await switchLanguageBehindDialog(page, "en");
  await expect(nameError).toHaveText("A project named “Shop” already exists. Choose another name.");
  await switchLanguageBehindDialog(page, "zh");
  await expect(nameError).toHaveText("專案「Shop」已存在，請改用其他名稱。");
  await page.locator("#project-name-cancel").click();
  await expect(page.locator("#project-name-dialog")).toBeHidden();

  // Files the service cannot read: one sentence for each code; the dialog stays on step 1.
  await showHistory(page);
  await page.locator("#select-sbom-btn").click();
  const step1Error = page.locator("#sbom-modal-step1-error");
  const files = [
    [{ name: "truncated.json", mimeType: "application/json", buffer: Buffer.from('{"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [') },
      "此檔案不是有效的 JSON，可能不完整或已損毀。請檢查檔案後重新選擇。",
      "This file is not valid JSON. It may be incomplete or damaged. Check the file and choose it again."],
    [{ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("hello world") },
      "不支援此檔案類型，請選擇 CycloneDX 或 SPDX JSON 格式的 SBOM。",
      "This file type is not supported. Choose a CycloneDX or SPDX JSON SBOM."],
    [{ name: "bom.xml", mimeType: "application/xml", buffer: Buffer.from('<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1"></bom>') },
      "目前不支援 XML 格式的 SBOM，請選擇 CycloneDX 或 SPDX JSON 格式的 SBOM。",
      "SBOMs in XML format are not supported yet. Choose a CycloneDX or SPDX JSON SBOM."],
  ];
  for (const [file, zh, en] of files) {
    await page.locator("#sbom-file-input").setInputFiles(file);
    await page.locator("#sbom-modal-preview-btn").click();
    await expect(step1Error).toHaveText(zh);
    await expect(page.locator("#sbom-modal-preview-btn")).toBeEnabled();
    await expect(page.locator("#sbom-pick-file-btn")).toBeEnabled();
    await switchLanguageBehindDialog(page, "en");
    await expect(step1Error).toHaveText(en);
    await switchLanguageBehindDialog(page, "zh");
    await expect(step1Error).toHaveText(zh);
  }
  await page.keyboard.press("Escape");
  await expect(page.locator("#sbom-modal")).toBeHidden();

  await upload(page, sbom("shop-lib", "1.0.0"), "shop1");

  // Another file under a name in use: the name field is marked and focused.
  const step2Error = page.locator("#sbom-modal-step2-error");
  const versionInput = page.locator("#sbom-version-input");
  const commit = page.locator("#sbom-modal-commit-btn");
  await openPreview(page, sbom("shop-lib", "2.0.0"));
  await versionInput.fill("shop1");
  await commit.click();
  await expect(step2Error).toHaveText("版本「shop1」已存在，請改用其他版本名稱。");
  await expect(versionInput).toHaveAttribute("aria-invalid", "true");
  await expect(versionInput).toBeFocused();
  await expect(versionInput).toHaveAccessibleDescription(/版本「shop1」已存在/);
  await expect(commit).toBeEnabled();
  await switchLanguageBehindDialog(page, "en");
  await expect(step2Error).toHaveText("A version named “shop1” already exists. Choose another name.");
  await switchLanguageBehindDialog(page, "zh");
  await expect(step2Error).toHaveText("版本「shop1」已存在，請改用其他版本名稱。");
  await page.keyboard.press("Escape");
  await expect(page.locator("#sbom-modal")).toBeHidden();

  // The same file saved meanwhile from elsewhere: a message with the existing version.
  const file = sbom("shop-lib", "3.0.0");
  await openPreview(page, file);
  const table = `${service.url}/projects/${project}/sboms`;
  const { data: parsed } = await (await request.post(`${table}/preview`, { multipart: { file } })).json();
  expect((await request.post(table, { data: { ...parsed, version: "shop2" } })).status()).toBe(200);
  await versionInput.fill("shop3");
  await commit.click();
  await expect(step2Error).toHaveText("此檔案已存在於版本 shop2，請返回改選其他檔案。");
  await expect(versionInput).toHaveAttribute("aria-invalid", "false");
  await expect(commit).toBeEnabled();
  await switchLanguageBehindDialog(page, "en");
  await expect(step2Error).toHaveText("This file already exists in version shop2. Go back and choose another file.");
  await switchLanguageBehindDialog(page, "zh");
  await expect(step2Error).toHaveText("此檔案已存在於版本 shop2，請返回改選其他檔案。");
  await expect(page.locator("#sbom-modal")).toBeVisible();
});

test("an unknown code shows the service's text; a code without meaning or no body shows the fallback", async ({ page, service }) => {
  await page.goto(service.url);
  await page.locator("#lang-zh").click();
  // A code that tells the user nothing: the action's sentence, not the service's English.
  await page.route("**/projects/*/versions", route => route.fulfill({ status: 500, json: { error: "sql: database is locked", code: "INTERNAL_ERROR" } }), { times: 1 });
  await createProject(page, "Codes");
  await showHistory(page);
  const historyFailure = page.locator("#version-history-list").getByRole("alert");
  await expect(historyFailure).toHaveText("無法載入版本，請再試一次。");
  await page.locator("#version-history-list").getByRole("button", { name: "重試" }).click();
  await expect(page.locator("#version-history-list")).toHaveText("尚無版本，請先匯入 SBOM。");

  await page.locator("#select-sbom-btn").click();
  await page.locator("#sbom-file-input").setInputFiles(sbom("codes-lib", "1.0.0"));
  const step1Error = page.locator("#sbom-modal-step1-error");
  // A code the interface does not know (a newer service): its text, unchanged by a language switch.
  await page.route("**/sboms/preview", route => route.fulfill({ status: 400, json: { error: "Quota exceeded for today", code: "QUOTA_EXCEEDED" } }), { times: 1 });
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(step1Error).toHaveText("Quota exceeded for today");
  await switchLanguageBehindDialog(page, "en");
  await expect(step1Error).toHaveText("Quota exceeded for today");
  // Neither code nor text: the fallback for the status, which re-translates.
  await page.route("**/sboms/preview", route => route.fulfill({ status: 400, json: {} }), { times: 1 });
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(step1Error).toHaveText("Could not read this file. Choose a CycloneDX or SPDX JSON SBOM.");
  await switchLanguageBehindDialog(page, "zh");
  await expect(step1Error).toHaveText("無法讀取此檔案，請選擇 CycloneDX 或 SPDX JSON 格式的 SBOM。");
});

test("a hostile service message stays inert text and wraps at 1440, 1024, 390 and 320", async ({ page, service }) => {
  const hostile = `<img src=x onerror="window.__injected = 1"><b>bold</b> "quoted" & ${"x".repeat(400)} 中文說明`;
  await page.goto(service.url);
  await createProject(page, "Hostile");
  await page.route("**/projects/*/versions", route => route.fulfill({ status: 500, json: { error: hostile } }));
  await page.route("**/sboms/preview", route => route.fulfill({ status: 400, json: { error: hostile } }));
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  // The message keeps inside its box, and the box inside the given container.
  const fits = (locator, container) => locator.evaluate((el, selector) => {
    const box = el.getBoundingClientRect();
    const outer = el.closest(selector).getBoundingClientRect();
    return el.scrollWidth <= el.clientWidth && box.left >= outer.left - 0.5 && box.right <= outer.right + 0.5;
  }, container);
  for (const width of [1440, 1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await page.reload();
    await showHistory(page);
    const failure = page.locator("#version-history-list").getByRole("alert");
    await expect(failure).toHaveText(hostile);
    expect(await fits(failure, "#version-history-list"), `history message at ${width}`).toBe(true);
    expect(await overflow(), `history at ${width}`).toBeLessThanOrEqual(0);

    await page.locator("#select-sbom-btn").click();
    await page.locator("#sbom-file-input").setInputFiles(sbom("hostile-lib", "1.0.0"));
    await page.locator("#sbom-modal-preview-btn").click();
    const error = page.locator("#sbom-modal-step1-error");
    await expect(error).toHaveText(hostile);
    expect(await fits(error, "#sbom-modal"), `import message at ${width}`).toBe(true);
    expect(await overflow(), `import at ${width}`).toBeLessThanOrEqual(0);
    await page.keyboard.press("Escape");
    await expect(page.locator("#sbom-modal")).toBeHidden();
  }
  await expect(page.locator("#version-history-list img, #version-history-list b, #sbom-modal img, #sbom-modal b")).toHaveCount(0);
  expect(await page.evaluate(() => window.__injected)).toBeUndefined();
});

// On macOS, WebKit's Tab stops on buttons and links only with Option (Alt).
function tabKeyFor(browserName) {
  return browserName === "webkit" && process.platform === "darwin" ? "Alt+Tab" : "Tab";
}

// Focus order from the top of the page: the skip link, then the sidebar, then main.
async function tabOrder(page, count, browserName) {
  await page.reload();
  await expect(page.locator("#project-menu-btn-text")).not.toHaveText(/^(Select project|選擇專案)$/);
  const order = [];
  for (let i = 0; i < count; i++) {
    await page.keyboard.press(tabKeyFor(browserName));
    order.push(await page.evaluate(() => {
      const el = document.activeElement;
      return el.id || el.className || el.tagName;
    }));
  }
  return order;
}

test("the sidebar is a rail at 1024px with tooltips, a project menu and a language menu beside it", async ({ page, service, browserName }) => {
  const tabKey = tabKeyFor(browserName);
  // Wide screens: the expanded column, focus order skip link → sidebar → main.
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await expect(page.locator("#project-menu-btn-text")).toHaveText("default");
  expect(Math.round((await page.locator("#app-sidebar").boundingBox()).width)).toBe(240);
  expect(await tabOrder(page, 9, browserName)).toEqual(["site-skip", "sidebar-toggle", "project-menu-btn", "main-tab-analysis",
    "main-tab-diff", "tutorial-btn", "lang-zh", "lang-en", "search-input"]);

  await page.setViewportSize({ width: 1024, height: 800 });
  const sidebar = page.locator("#app-sidebar");
  await expect.poll(async () => Math.round((await sidebar.boundingBox()).width)).toBe(80);
  const toggle = page.locator("#sidebar-toggle");
  await expect(toggle).toHaveAccessibleName("Expand sidebar");
  expect(await tabOrder(page, 8, browserName)).toEqual(["site-skip", "sidebar-toggle", "project-menu-btn", "main-tab-analysis",
    "main-tab-diff", "tutorial-btn", "language-menu-btn", "search-input"]);

  // Items show a short label; the full name stays the accessible name and shows
  // in a tooltip on keyboard focus, 8px right of the rail; Esc hides it.
  const diffTab = page.getByRole("button", { name: "Compare Versions", exact: true });
  await expect(diffTab.locator(".rail-label")).toHaveText("Compare");
  await expect(page.locator("#lang-zh")).toBeHidden();
  await page.locator("#main-tab-analysis").focus();
  await page.keyboard.press(tabKey);
  await expect(diffTab).toBeFocused();
  const tooltip = page.locator("#rail-tooltip");
  await expect(tooltip).toBeVisible();
  await expect(tooltip).toHaveText("Compare Versions");
  const tipBox = await tooltip.boundingBox();
  const diffBox = await diffTab.boundingBox();
  expect(Math.round(tipBox.x)).toBe(88);
  expect(Math.abs((tipBox.y + tipBox.height / 2) - (diffBox.y + diffBox.height / 2))).toBeLessThanOrEqual(1);
  await page.keyboard.press("Escape");
  await expect(tooltip).toBeHidden();
  await expect(diffTab).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(diffTab).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("#panel-diff")).toBeVisible();
  await page.getByRole("button", { name: "SBOM Analysis", exact: true }).click();
  await expect(page.locator("#panel-analysis")).toBeVisible();

  // The project menu opens beside the rail item, focus on its first item, and
  // returns focus to the item when closed.
  const switcher = page.getByRole("button", { name: "Project: default", exact: true });
  await switcher.click();
  const projectMenu = page.locator("#project-menu");
  await expect(projectMenu).toBeVisible();
  const switcherBox = await switcher.boundingBox();
  const menuBox = await projectMenu.boundingBox();
  expect(Math.round(menuBox.x)).toBe(88);
  expect(Math.round(menuBox.y - switcherBox.y)).toBe(4);
  await expect(projectMenu.getByRole("menuitemradio", { name: "default" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(projectMenu).toBeHidden();
  await expect(switcher).toBeFocused();

  // The language item opens a menu with both languages, the current one checked;
  // choosing one translates the page and returns focus to the item.
  const languageButton = page.getByRole("button", { name: "Display language", exact: true });
  await languageButton.focus();
  await page.keyboard.press("Enter");
  const languageMenu = page.locator("#language-menu");
  await expect(languageMenu).toBeVisible();
  await expect(languageButton).toHaveAttribute("aria-expanded", "true");
  const languageBox = await languageButton.boundingBox();
  const languageMenuBox = await languageMenu.boundingBox();
  expect(Math.round(languageMenuBox.x)).toBe(88);
  expect(Math.round(languageMenuBox.y + languageMenuBox.height - (languageBox.y + languageBox.height))).toBe(2);
  const chinese = languageMenu.getByRole("menuitemradio", { name: "正體中文" });
  await expect(chinese).toBeFocused();
  await expect(languageMenu.getByRole("menuitemradio", { name: "English" })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Enter");
  await expect(page.locator("html")).toHaveAttribute("lang", "zh-Hant");
  await expect(languageMenu).toBeHidden();
  const languageButtonZh = page.getByRole("button", { name: "顯示語言", exact: true });
  await expect(languageButtonZh).toBeFocused();
  await expect(page.getByRole("button", { name: "版本比對", exact: true }).locator(".rail-label")).toHaveText("比對");
  await page.keyboard.press("Enter");
  await expect(languageMenu.getByRole("menuitemradio", { name: "正體中文" })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press(tabKey);
  await expect(languageMenu).toBeHidden();
  await expect(languageButtonZh).toBeFocused();

  // The top-left button expands the rail to the 240px column and collapses it again.
  await expect(toggle).toHaveAccessibleName("展開側欄");
  await toggle.click();
  await expect.poll(async () => Math.round((await sidebar.boundingBox()).width)).toBe(240);
  await expect(toggle).toHaveAccessibleName("收合側欄");
  await expect(page.locator("#lang-zh")).toBeVisible();
  await expect(toggle).toBeFocused();
  await toggle.click();
  await expect.poll(async () => Math.round((await sidebar.boundingBox()).width)).toBe(80);
  await expect(toggle).toHaveAccessibleName("展開側欄");

  // A project list longer than the window: the menu reaches the top of the
  // window, where it stays above the top bar; it scrolls with the wheel and
  // follows the keyboard to its last item.
  for (let i = 1; i <= 30; i++) {
    const created = await page.request.post(new URL("/projects", service.url).href, { data: { name: `Listed ${String(i).padStart(2, "0")}` } });
    expect(created.ok()).toBe(true);
  }
  await page.setViewportSize({ width: 1024, height: 600 });
  await page.reload();
  await page.locator("#project-menu-btn").click();
  await expect(projectMenu.locator("[data-project-id]")).toHaveCount(31);
  const menuTop = await projectMenu.evaluate(menu => {
    const box = menu.getBoundingClientRect();
    const first = menu.querySelector("[data-project-id]").getBoundingClientRect();
    return { top: Math.round(box.top), firstIsOnTop: menu.contains(document.elementFromPoint(first.left + first.width / 2, first.top + first.height / 2)) };
  });
  expect(menuTop.top).toBeLessThan(64);
  expect(menuTop.firstIsOnTop).toBe(true);
  const menuArea = await projectMenu.boundingBox();
  await page.mouse.move(menuArea.x + menuArea.width / 2, menuArea.y + menuArea.height / 2);
  await page.mouse.wheel(0, 300);
  await expect.poll(() => projectMenu.evaluate(menu => menu.scrollTop)).toBeGreaterThan(200);
  await page.waitForTimeout(200);
  expect(await projectMenu.evaluate(menu => menu.scrollTop)).toBeGreaterThan(200);
  await page.keyboard.press("End");
  const last = projectMenu.locator("[role^='menuitem']").last();
  await expect(last).toBeFocused();
  await expect(last).toBeInViewport();
});

test("at phone width a top bar opens the navigation drawer, which keeps focus and closes after navigating", async ({ page, service, browserName }) => {
  const tabKey = tabKeyFor(browserName);
  await page.setViewportSize({ width: 390, height: 800 });
  await page.goto(service.url);
  await expect(page.locator("#project-menu-btn-text")).toHaveText("default");
  const bar = await page.locator("#app-sidebar").boundingBox();
  expect(Math.round(bar.height)).toBe(52);
  const navigation = page.getByRole("navigation", { name: /^(Site navigation|網站導覽)$/ });
  await expect(navigation).toBeHidden();
  const main = page.locator("#main-content");
  expect(await tabOrder(page, 3, browserName)).toEqual(["site-skip", "sidebar-toggle", "search-toggle"]);
  await page.keyboard.press(tabKey);
  expect(await main.evaluate(el => el.contains(document.activeElement))).toBe(true);

  // Open: the same button closes it, the rest of the page is inert, Tab wraps.
  const openButton = page.getByRole("button", { name: "Open navigation menu", exact: true });
  await openButton.click();
  const closeButton = page.getByRole("button", { name: "Close navigation menu", exact: true });
  await expect(closeButton).toBeFocused();
  await expect(navigation).toBeVisible();
  expect(await main.evaluate(el => el.inert)).toBe(true);
  await expect(page.locator("#sidebar-scrim")).toBeVisible();
  await page.keyboard.press(`Shift+${tabKey}`);
  await expect(page.locator("#lang-en")).toBeFocused();
  await page.keyboard.press(tabKey);
  await expect(closeButton).toBeFocused();
  await page.keyboard.press(tabKey);
  await expect(page.locator("#project-menu-btn")).toBeFocused();

  // Esc closes it and focus returns to the menu button.
  await page.keyboard.press("Escape");
  await expect(navigation).toBeHidden();
  await expect(openButton).toBeFocused();
  expect(await main.evaluate(el => el.inert)).toBe(false);

  // Choosing a view closes it.
  await openButton.click();
  await page.getByRole("button", { name: "Compare Versions", exact: true }).click();
  await expect(navigation).toBeHidden();
  await expect(page.locator("#panel-diff")).toBeVisible();
  await expect(openButton).toBeFocused();

  // A press on the scrim closes it.
  await openButton.click();
  await page.mouse.click(370, 500);
  await expect(navigation).toBeHidden();

  // A menu inside the drawer: Esc closes the menu first, then the drawer.
  await openButton.click();
  await page.locator("#project-menu-btn").click();
  await expect(page.locator("#project-menu")).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#project-menu")).toBeHidden();
  await expect(navigation).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(navigation).toBeHidden();

  // Switching the project (here by creating one) closes it, focus on the menu button.
  await openNavDrawer(page);
  await createProject(page, "Phone project");
  await expect(navigation).toBeHidden();
  await expect(openButton).toBeFocused();

  // The language switch in the drawer keeps it open.
  await openNavDrawer(page);
  await page.locator("#lang-zh").click();
  await expect(page.getByRole("button", { name: "關閉導覽選單", exact: true })).toBeVisible();
  await page.keyboard.press("Escape");

  // The search button shows the search field as a full-width row above the breadcrumb.
  const searchButton = page.getByRole("button", { name: "搜尋", exact: true });
  await expect(page.getByRole("searchbox")).toBeHidden();
  await searchButton.click();
  await expect(searchButton).toHaveAttribute("aria-expanded", "true");
  const searchbox = page.getByRole("searchbox", { name: "搜尋元件或 CVE" });
  await expect(searchbox).toBeFocused();
  const searchBox = await page.locator("#search-area .search-field").boundingBox();
  const crumb = await page.locator("#breadcrumb").boundingBox();
  expect(searchBox.y + searchBox.height).toBeLessThanOrEqual(crumb.y);
  expect(Math.round(searchBox.x)).toBe(12);
  expect(Math.round(searchBox.width)).toBe(390 - 2 * 12);
  await searchButton.click();
  await expect(searchbox).toBeHidden();
  await expect(searchButton).toHaveAttribute("aria-expanded", "false");

  // Back to a wide window: no drawer state is left behind.
  await openNavDrawer(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect(navigation).toBeVisible();
  await expect.poll(() => main.evaluate(el => el.inert)).toBe(false);
  await expect(page.locator("#sidebar-scrim")).toBeHidden();
});

test("no main screen scrolls sideways at 1024, 390 and 320 pixels, the tutorial in both languages included", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Overflow check");
  await upload(page, sbom("overflow-fixture", "1.0.0"), "Overflow 1.0");
  await upload(page, sbom("overflow-fixture", "2.0.0"), "Overflow 2.0");
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  for (const width of [1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    const phone = width < 640;
    const go = async id => {
      if (phone) await openNavDrawer(page);
      await page.locator("#" + id).click();
    };
    await go("main-tab-analysis");
    await showHistory(page);
    expect(await overflow(), `history at ${width}`).toBeLessThanOrEqual(0);
    await page.getByRole("tab", { name: "Overflow 1.0", exact: true }).click();
    const component = page.locator("#active-topology").getByRole("button", { name: "overflow-fixture" });
    await expect(component).toBeVisible();
    expect(await overflow(), `version tab at ${width}`).toBeLessThanOrEqual(0);
    await component.click();
    await expect(page.locator("#component-drawer")).toBeVisible();
    expect(await overflow(), `details at ${width}`).toBeLessThanOrEqual(0);
    await page.keyboard.press("Escape");
    await expect(page.locator("#component-drawer")).toBeHidden();
    if (phone) {
      await openNavDrawer(page);
      expect(await overflow(), `drawer at ${width}`).toBeLessThanOrEqual(0);
      await closeNavDrawer(page);
    }
    await go("main-tab-diff");
    await page.locator("#diff-select-a").selectOption("Overflow 1.0");
    await page.locator("#diff-select-b").selectOption("Overflow 2.0");
    await page.locator("#diff-compare-btn").click();
    await expect(page.locator("#diff-table")).toBeVisible();
    expect(await overflow(), `compare at ${width}`).toBeLessThanOrEqual(0);
    if (phone) await page.locator("#search-toggle").click();
    await page.locator("#search-input").fill("overflow");
    await expect(page.locator("#search-results button").first()).toBeVisible();
    expect(await overflow(), `search at ${width}`).toBeLessThanOrEqual(0);
    await page.locator("#search-input").press("Escape");
    if (phone) await page.locator("#search-toggle").click();
    await go("main-tab-analysis");
    await showHistory(page);
    await page.locator("#select-sbom-btn").click();
    await expect(page.locator("#sbom-modal")).toBeVisible();
    expect(await overflow(), `import at ${width}`).toBeLessThanOrEqual(0);
    await page.keyboard.press("Escape");
    await expect(page.locator("#sbom-modal")).toBeHidden();
    // The tutorial, its illustrations included, in both languages.
    await go("tutorial-btn");
    await expect(page.locator("#panel-tutorial")).toBeVisible();
    for (const lang of ["zh", "en"]) {
      if (phone) await openNavDrawer(page);
      if (width >= 640 && width < 1100) await chooseRailLanguage(page, lang === "zh" ? "正體中文" : "English");
      else await page.locator("#lang-" + lang).click();
      if (phone) await closeNavDrawer(page);
      await expect(page.locator("html")).toHaveAttribute("lang", lang === "zh" ? "zh-Hant" : "en");
      expect(await overflow(), `tutorial ${lang} at ${width}`).toBeLessThanOrEqual(0);
      expect(await page.locator("#panel-tutorial").evaluate(panel => [...panel.querySelectorAll("figure, figure *")]
        .filter(el => el.scrollWidth > el.clientWidth + 1 && getComputedStyle(el).overflowX !== "visible").map(el => el.className)), `tutorial ${lang} at ${width}`).toEqual([]);
      expect(await page.locator("#panel-tutorial").evaluate(panel => [...panel.querySelectorAll("figure")]
        .filter(figure => [...figure.querySelectorAll("*")].some(el => { const r = el.getBoundingClientRect(), f = figure.getBoundingClientRect();
          return r.width > 0 && (r.right > f.right + 0.5 || r.left < f.left - 0.5); })).length), `tutorial ${lang} at ${width}`).toBe(0);
    }
  }
});

// The tutorial is a view of the main page (sidebar link, breadcrumb, #tutorial).
async function openTutorial(page) {
  await page.locator("#tutorial-btn").click();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
}

test("the tutorial opens as a view, keeps the other views' state and follows its address", async ({ page, service }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await createProject(page, "Tutorial project");
  await upload(page, sbom("tutorial-fixture", "1.0.0"), "Alpha");
  await upload(page, sbom("tutorial-fixture", "2.0.0"), "Beta");
  const alpha = page.getByRole("tab", { name: "Alpha", exact: true });
  await alpha.click();
  await expect(alpha).toHaveAttribute("aria-selected", "true");

  // From the sidebar: selected like the other items, only 「操作教學」 in the breadcrumb.
  const link = page.locator("#tutorial-btn");
  const crumb = page.locator("#breadcrumb-list");
  await openTutorial(page);
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await expect(link).toHaveAttribute("aria-current", "page");
  await expect(page.locator("#main-tab-analysis")).toHaveAttribute("aria-pressed", "false");
  await expect(page.locator("#main-tab-diff")).toHaveAttribute("aria-pressed", "false");
  await expect(page.locator("#panel-analysis")).toBeHidden();
  await expect(page.locator("#analysis-tabbar")).toBeHidden();
  await expect(crumb.locator("li")).toHaveText(["Tutorial"]);
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Tutorial");
  await expect(page.getByRole("heading", { level: 2, name: "How to use ex-sbom" })).toBeVisible();
  await expect(page.locator(".app-main")).toHaveCSS("background-color", "rgb(255, 255, 255)");

  // Back to the analysis: the version tab is still selected, the fragment is gone.
  await page.locator("#main-tab-analysis").click();
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await expect(alpha).toHaveAttribute("aria-selected", "true");
  await expect(link).toHaveAttribute("aria-current", "false");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Alpha");

  // A comparison survives a visit to the tutorial; Back and Forward move between them.
  await page.locator("#main-tab-diff").click();
  await page.locator("#diff-select-a").selectOption("Alpha");
  await page.locator("#diff-select-b").selectOption("Beta");
  await page.locator("#diff-compare-btn").click();
  await expect(page.locator("#diff-table")).toBeVisible();
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Alpha → Beta");
  await openTutorial(page);
  await page.goBack();
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await expect(page.locator("#panel-diff")).toBeVisible();
  await expect(page.locator("#diff-table")).toBeVisible();
  await expect(page.locator("#diff-select-a")).toHaveValue("Alpha");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Alpha → Beta");
  await page.goForward();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(link).toHaveAttribute("aria-current", "page");

  // Reload keeps the tutorial; the old address opens it in the main page.
  await page.reload();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(crumb.locator("li")).toHaveText(["Tutorial"]);
  // The skip link jumps into the page: the tutorial stays, and so does its address.
  await page.locator(".site-skip").focus();
  await page.keyboard.press("Enter");
  await expect(page.locator("#main-content")).toBeFocused();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await page.reload();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await page.goto(new URL("/tutorial", service.url).href);
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(link).toHaveAttribute("aria-current", "page");

  // Switching the project keeps the tutorial; the analysis shows the new project afterwards.
  await projectMenuAction(page, "New project");
  await page.locator("#project-name-input").fill("Second project");
  await page.locator("#project-name-submit").click();
  await expect(page.locator("#project-name-dialog")).toBeHidden();
  await expect(page.locator("#project-menu-btn-text")).toHaveText("Second project");
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(crumb.locator("li")).toHaveText(["Tutorial"]);
  await page.locator("#main-tab-analysis").click();
  await expect(page.locator("#history-tab")).toHaveAttribute("aria-selected", "true");
  await expect(page.getByText("No versions yet. Import an SBOM to start.")).toBeVisible();
  await expect(crumb.locator("li")).toHaveText(["Second project", "SBOM Analysis", "Imported SBOMs"]);
});

test("the tutorial link works in the rail and in the phone drawer, and On this page shows only beside a wide column", async ({ page, service, browserName }) => {
  const tabKey = tabKeyFor(browserName);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await expect(page.locator("#project-menu-btn-text")).toHaveText("default");
  await openTutorial(page);
  const toc = page.getByRole("navigation", { name: "On this page" });
  await expect(toc).toBeVisible();
  await expect(toc.getByRole("link")).toHaveCount(12);
  // A link moves focus to its heading and leaves the address alone.
  await toc.getByRole("link", { name: "Things to know" }).click();
  await expect(page.getByRole("heading", { level: 3, name: "Things to know" })).toBeFocused();
  await toc.getByRole("link", { name: "5. View components" }).focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { level: 4, name: "View components" })).toBeFocused();
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  // From the heading, Tab passes over the illustrations to the list.
  await page.keyboard.press(tabKey);
  await expect(toc.getByRole("link", { name: "Why we made this tool" })).toBeFocused();

  // Rail: short label, tooltip with the full name, selected like the other items.
  await page.setViewportSize({ width: 1024, height: 800 });
  const link = page.locator("#tutorial-btn");
  await expect(link.locator(".rail-label")).toHaveText("Tutorial");
  await expect(toc).toBeHidden();
  await page.locator("#main-tab-analysis").click();
  await expect(link).toHaveAttribute("aria-current", "false");
  await page.locator("#main-tab-diff").focus();
  await page.keyboard.press(tabKey);
  await expect(link).toBeFocused();
  await expect(page.locator("#rail-tooltip")).toHaveText("Tutorial");
  await page.keyboard.press("Enter");
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(link).toHaveAttribute("aria-current", "page");
  await expect(page.locator(".tutorial-caption").first()).toHaveText("Illustration · Project item in the collapsed sidebar and project menu (excerpt)", { useInnerText: true });

  // Phone: the drawer closes after choosing the tutorial, focus on the menu button.
  await page.setViewportSize({ width: 390, height: 800 });
  await openNavDrawer(page);
  await page.locator("#main-tab-analysis").click();
  await expect(page.locator("#panel-tutorial")).toBeHidden();
  await openNavDrawer(page);
  await page.locator("#tutorial-btn").click();
  await expect(page.getByRole("navigation", { name: "Site navigation" })).toBeHidden();
  await expect(page.getByRole("button", { name: "Open navigation menu", exact: true })).toBeFocused();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(page.locator("#breadcrumb-list li")).toHaveText(["Tutorial"]);
  await expect(toc).toBeHidden();
  await expect(page.locator(".tutorial-caption").first()).toHaveText("Illustration · Project switcher and project menu in the sidebar (excerpt)", { useInnerText: true });
});

// The reading column sits in the middle of the main area, together with the
// "On this page" list when that is shown.
test("the tutorial column is centred in the main area", async ({ page, service }) => {
  const margins = () => page.evaluate(() => {
    const layout = document.querySelector("#panel-tutorial .tutorial-layout").getBoundingClientRect();
    const shown = [...document.querySelectorAll("#panel-tutorial .tutorial-article, #panel-tutorial .tutorial-toc")]
      .map(node => node.getBoundingClientRect()).filter(rect => rect.width > 0);
    const left = Math.min(...shown.map(rect => rect.left)) - layout.left;
    const right = layout.right - Math.max(...shown.map(rect => rect.right));
    return { left, right, parts: shown.length };
  });
  for (const [width, parts] of [[1440, 2], [1200, 1], [1024, 1]]) {
    await page.setViewportSize({ width, height: 900 });
    await page.goto(new URL("/#tutorial", service.url).href);
    await expect(page.locator("#panel-tutorial")).toBeVisible();
    const result = await margins();
    expect(result.parts, `parts at ${width}`).toBe(parts);
    expect(result.left, `left margin at ${width}`).toBeGreaterThan(0);
    expect(Math.abs(result.left - result.right), `centred at ${width}`).toBeLessThanOrEqual(1);
  }
});

// The illustrations reuse the product's classes, some of which float above the
// page (a menu); inside an illustration they must stay under the real floating
// parts. The search panel looks the same whether or not the tutorial is behind it.
test("the search panel is drawn above the tutorial's illustrations", async ({ page, service }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(new URL("/#tutorial", service.url).href);
  const panel = page.locator("#panel-tutorial");
  await expect(panel).toBeVisible();
  // Enough results for the panel to reach step 1's copy of the project menu.
  const results = Array.from({ length: 8 }, (_, i) => ({
    sbom: `v${i + 1}`, component: "commons-io", version: "2.6", vuln_count: 2, level: 0, has_vuln: true, has_vuln_dep: false, match_type: "component",
  }));
  await page.route("**/search?*", route => route.fulfill({ json: { data: { query: "commons-io", results, total: results.length } } }));
  await page.locator("#search-input").fill("commons-io");
  const popover = page.locator(".search-popover");
  await expect(popover.locator(".search-row")).toHaveCount(8);
  const overlap = await page.evaluate(() => {
    const a = document.querySelector(".search-popover").getBoundingClientRect();
    const b = document.querySelector("#panel-tutorial .tutorial-replica .menu").getBoundingClientRect();
    return Math.min(a.right, b.right) - Math.max(a.left, b.left) > 8 && Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top) > 8;
  });
  expect(overlap, "the panel covers part of the illustration").toBe(true);
  // Inside the panel's rounded corners, where nothing behind it can show.
  const box = await popover.boundingBox();
  const clip = { x: box.x + 12, y: box.y + 12, width: box.width - 24, height: box.height - 24 };
  const withTutorial = await page.screenshot({ clip });
  await panel.evaluate(node => { node.style.visibility = "hidden"; });
  const without = await page.screenshot({ clip });
  expect(withTutorial.equals(without), "nothing of the tutorial shows through or above the panel").toBe(true);
});

test("every tutorial text follows the language, illustrations included, and the illustrations are inert", async ({ page, service, browserName }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(new URL("/#tutorial", service.url).href);
  await expect(page.locator("#project-menu-btn-text")).toHaveText("default");
  const panel = page.locator("#panel-tutorial");
  await expect(panel).toBeVisible();

  // Outline: the view title, four sections, eight steps in an ordered list.
  await expect(panel.getByRole("heading", { level: 2 })).toHaveText(["How to use ex-sbom"]);
  await expect(panel.getByRole("heading", { level: 3 })).toHaveText(["Why we made this tool", "Steps", "Indicators: CVSS, EPSS and LEV", "Things to know"]);
  await expect(panel.locator("ol > li")).toHaveCount(8);
  await expect(panel.locator("figure")).toHaveCount(10);
  await expect(panel.locator("figure > figcaption")).toHaveCount(10);

  // Each string key shows its text in both languages (the tables of i18n.js),
  // and no key is left in the other language after a switch.
  const check = lang => panel.evaluate(async (root, lang) => {
    const { i18n } = await import("/static/js/shared/i18n.js");
    const text = (l, el) => i18n.data[l][el.dataset.i18n]
      .replace(/{(\d+)}/g, (_, i) => JSON.parse(el.dataset.i18nArgs || "[]")[i]).replaceAll("**", "");
    const other = lang === "zh" ? "en" : "zh";
    const wrong = [];
    for (const el of root.querySelectorAll("[data-i18n]")) {
      const want = text(lang, el);
      if (el.textContent !== want) wrong.push(`${el.dataset.i18n}: "${el.textContent}" ≠ "${want}"`);
      else if (want !== text(other, el) && el.textContent === text(other, el)) wrong.push(`${el.dataset.i18n} still in ${other}`);
    }
    const used = new Set([...root.querySelectorAll("[data-i18n]")].map(el => el.dataset.i18n));
    const unused = Object.keys(i18n.data.en).filter(key => key.startsWith("tutorial") && key !== "tutorialBtn" && !used.has(key));
    return { wrong, unused, count: used.size };
  }, lang);
  let result = await check("en");
  expect(result.wrong).toEqual([]);
  expect(result.unused).toEqual([]);
  expect(result.count).toBeGreaterThan(70);
  await page.locator("#lang-zh").click();
  result = await check("zh");
  expect(result.wrong).toEqual([]);
  // Shell strings and a few texts exactly as written for the page.
  await expect(panel.getByRole("heading", { level: 2 })).toHaveText(["ex-sbom 操作教學"]);
  await expect(panel.getByRole("heading", { level: 3 })).toHaveText(["為什麼要做這個工具？", "使用步驟", "弱點指標：CVSS、EPSS 與 LEV", "使用須知"]);
  await expect(page.locator("#breadcrumb-list li")).toHaveText(["操作教學"]);
  await expect(panel.locator("[data-shell-i18n]")).toHaveText(["ex-sbom 操作教學", "專案範圍", "已匯入的 SBOM", "清除搜尋", "版本比對"]);
  // The introduction: one sentence, then three points with their lead words in bold.
  await expect(panel.locator(".tutorial-points > li")).toHaveCount(3);
  await expect(panel.locator(".tutorial-points strong")).toHaveText(["匯入並保存", "查看", "比對與匯出"]);
  await expect(panel.locator(".tutorial-caption").first()).toHaveText("畫面示意 · 側欄的專案切換器與專案選單（節錄）", { useInnerText: true });
  await expect(panel.locator("#tutorial-step-1 + .tutorial-step-body strong")).toHaveText(["「專案範圍」", "「新增專案」", "「建立專案」"]);
  await page.locator("#lang-en").click();
  await expect(panel.locator("#tutorial-step-1 + .tutorial-step-body strong")).toHaveText(["Project scope", "New project", "Create project"]);

  // The copies of controls: inert, hidden from assistive technology, no ids.
  const replicas = panel.locator(".tutorial-replica");
  await expect(replicas).toHaveCount(10);
  expect(await replicas.evaluateAll(list => list.every(el => el.inert && el.getAttribute("aria-hidden") === "true" && !el.querySelector("[id]")))).toBe(true);
  for (const role of ["button", "link", "combobox", "textbox", "menu", "menuitem", "table", "list"]) {
    await expect(replicas.getByRole(role), role).toHaveCount(0);
  }
  // Only the real controls answer to their names while the tutorial is shown.
  await expect(page.getByRole("button", { name: "Import SBOM" })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Download PDF Report" })).toHaveCount(0);
  await page.locator(".tutorial-replica .control-primary").first().click({ force: true });
  await expect(page.locator("#sbom-modal")).toBeHidden();
  // Tab goes from the search field straight to the On this page links.
  await page.locator("#search-input").focus();
  await page.keyboard.press(tabKeyFor(browserName));
  await expect(page.getByRole("link", { name: "Why we made this tool" })).toBeFocused();
  for (let i = 0; i < 14; i++) await page.keyboard.press(tabKeyFor(browserName));
  expect(await page.evaluate(() => Boolean(document.activeElement.closest(".tutorial-replica")))).toBe(false);
});

test("a failed topology shows one line with Retry, and the report button shows its busy state", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Topology states");
  // Every topology request fails until 「重試」 (opening the new tab may ask more
  // than once): first without a body, then with the service's text.
  let topologyReply = "empty";
  await page.route(url => new URL(url).pathname.endsWith("/topology"), route =>
    topologyReply === "empty" ? route.fulfill({ status: 500 })
      : topologyReply === "text" ? route.fulfill({ status: 500, json: { error: "internal detail" } })
        : route.continue());
  await upload(page, sbom("state-lib", "1.0.0"), "R1");
  const panel = page.locator("#tab-content");
  const failure = panel.getByRole("alert");
  // No text from the service: the translated sentence, which follows the language.
  await expect(failure).toHaveText("Could not process the data. Please try again.");
  await page.locator("#lang-zh").evaluate(button => button.click());
  await expect(failure).toHaveText("資料處理失敗，請再試一次。");
  await page.locator("#lang-en").evaluate(button => button.click());
  await expect(failure).toHaveText("Could not process the data. Please try again.");
  // The service's text replaces it and stays on a language change.
  topologyReply = "text";
  await panel.getByRole("button", { name: "Retry" }).click();
  await expect(failure).toHaveText("internal detail");
  await page.locator("#lang-zh").evaluate(button => button.click());
  await expect(failure).toHaveText("internal detail");
  await expect(panel.getByRole("button", { name: "重試" })).toBeVisible();
  await page.locator("#lang-en").evaluate(button => button.click());
  await expect(failure).toHaveText("internal detail");
  topologyReply = "ok";
  await panel.getByRole("button", { name: "Retry" }).click();
  await expect(panel.getByRole("heading", { name: "R1" })).toBeFocused();
  await expect(page.locator("#active-topology").getByRole("button", { name: "state-lib" })).toBeVisible();
  await expect(failure).toHaveCount(0);

  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/report?*", async route => { await held; await route.continue(); }, { times: 1 });
  const report = panel.getByRole("button", { name: "Download PDF Report" });
  await report.focus();
  const download = page.waitForEvent("download");
  await page.keyboard.press("Enter");
  const busy = panel.getByRole("button", { name: "Preparing the PDF report…" });
  await expect(busy).toHaveAttribute("aria-disabled", "true");
  await expect(busy).toBeFocused();
  await expect(panel.getByRole("status")).toHaveText("Preparing the PDF report…");
  release();
  await download;
  await expect(report).toBeFocused();
  await expect(report).not.toHaveAttribute("aria-disabled", "true");
});

// English labels are longer than the Chinese ones the columns were measured with;
// this machine draws them with its Latin fallback (Arial metrics, close to Helvetica).
test("compare cells and the search field keep long English labels inside at 1024 and 390, and the page fits beside the expanded sidebar at 640", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "English widths");
  await upload(page, sbom("lodash", "4.17.20"), "v1.0.0");
  await upload(page, sbom("lodash", "4.17.21"), "v1.1.0");
  await page.route("**/projects/*/diff?*", route => route.fulfill({ json: { data: { by_level: {
    0: { added: [],
         removed: [{ name: "left-pad", version_a: "1.3.0", vulns_a: 1, max_cvss_a: "5.3", has_vuln: true, has_vuln_dep: true }],
         changed: [{ name: "lodash", version_a: "4.17.20", version_b: "4.17.21", vulns_a: 4, vulns_b: 2, max_cvss_a: "9.1", max_cvss_b: "8.1",
                     max_epss_a: "0.1364", max_epss_b: "0.0139", has_vuln: true, has_vuln_dep: true }],
         total_vulns_a: 4, total_vulns_b: 2 },
  } } } }));
  const overflowingCells = () => page.locator("#diff-table").evaluate(table =>
    Array.from(table.querySelectorAll("th, td"), cell => (cell.scrollWidth > cell.clientWidth
      ? `${cell.className || cell.tagName}: ${cell.clientWidth} < ${cell.scrollWidth} "${cell.textContent.trim()}"` : "")).filter(Boolean));
  // A placeholder wider than its field ends with an ellipsis instead of being cut.
  const placeholderFits = () => page.locator("#search-input").evaluate(input => {
    const style = getComputedStyle(input);
    const context = document.createElement("canvas").getContext("2d");
    context.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
    const room = input.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
    return context.measureText(input.placeholder).width <= room || style.textOverflow === "ellipsis";
  });
  for (const width of [1024, 390]) {
    await page.setViewportSize({ width, height: 800 });
    const phone = width < 640;
    if (phone) await openNavDrawer(page);
    await page.locator("#main-tab-diff").click();
    await page.locator("#diff-select-a").selectOption("v1.0.0");
    await page.locator("#diff-select-b").selectOption("v1.1.0");
    await page.locator("#diff-compare-btn").click();
    const rows = page.locator("#diff-table .diff-row");
    await expect(rows).toHaveCount(2);
    await expect(rows.filter({ hasText: "lodash" })).toContainText(/Changed\s*lodash\s*Known vulnerability\s*Vulnerable dependency/);
    expect(await overflowingCells(), `compare at ${width}`).toEqual([]);
    if (phone) await page.locator("#search-toggle").click();
    await expect(page.locator("#search-input")).toBeVisible();
    expect(await placeholderFits(), `search placeholder at ${width}`).toBe(true);
    if (phone) await page.locator("#search-toggle").click();
  }

  // 640px with the sidebar expanded by its button: the column is narrower than
  // at 640px beside the rail. The selects keep room for a version name, and
  // the tutorial's illustrations stay inside the page.
  await page.setViewportSize({ width: 640, height: 800 });
  await page.locator("#sidebar-toggle").click();
  await expect(page.locator(".app-shell")).toHaveAttribute("data-sidebar", "expanded");
  await expect(page.locator("#diff-table .diff-row")).toHaveCount(2);
  expect(await page.locator("#panel-diff .diff-controls").evaluate(controls => Math.min(...Array.from(controls.querySelectorAll("select"), select => {
    const style = getComputedStyle(select);
    return select.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
  })))).toBeGreaterThan(100);
  await openTutorial(page);
  expect(await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth)).toBe(0);
});

// Safari does not move focus to a button pressed with the pointer. A script's
// element.click() moves focus in no engine, so it stands in for that press here.
test("a press that does not move focus still leaves focus where the flows expect it", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Pointer focus");
  await uploadTree(page, "R1");
  const press = locator => locator.evaluate(element => element.click());

  // The import dialog gives focus back to 「匯入 SBOM」 when it is dismissed.
  await showHistory(page);
  const trigger = page.locator("#select-sbom-btn");
  const dialog = page.locator("#sbom-modal");
  await press(trigger);
  await expect(dialog).toBeVisible();
  await press(page.locator("#sbom-modal-step1").getByRole("button", { name: "Close" }));
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
  await press(trigger);
  await expect(dialog).toBeVisible();
  await press(page.locator("#sbom-modal-cancel"));
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();

  // 「顯示全部路徑」 keeps focus on the toggle, which now reads 「顯示較少」.
  const component = { name: "alpha", version: "1.0.0", licences: "", vuln_number: 0, vulns: [] };
  const paths = Array.from({ length: 5 }, (_, i) => ({ start: "alpha", end: "beta", path: ["alpha", `hop-${i}`, "beta"] }));
  await page.route("**/topology/component?*", route => route.fulfill({ json: { data: component } }));
  await page.route("**/topology/component/vuln-dep?*", route => route.fulfill({ json: { data: paths } }));
  await page.getByRole("tab", { name: "R1", exact: true }).click();
  await page.locator("#active-topology").getByRole("button", { name: "alpha", exact: true }).click();
  const content = page.locator("#component-drawer-content");
  await press(content.getByRole("button", { name: "Show all 5 paths" }));
  await expect(content.locator(".cd-path:visible")).toHaveCount(5);
  await expect(content.getByRole("button", { name: "Show less" })).toBeFocused();

  // Focus leaving the page from the search field, so that no element receives it
  // (Shift+Tab into the browser's controls), collapses the panel and keeps the
  // query; a press on a part of the panel that cannot take focus does not.
  const input = page.locator("#search-input");
  const popover = page.locator("#search-popover");
  await input.fill("alpha");
  await expect(page.locator("#search-status")).toHaveText(/^Search results: \d+$/);
  await page.locator("#search-status").click();
  await expect(popover).toBeVisible();
  await input.focus();
  await expect(popover).toBeVisible();
  await input.evaluate(element => element.blur());
  await expect(popover).toBeHidden();
  await expect(input).toHaveValue("alpha");
});

// A file the parser rejects: the sentence is in the interface language and the
// service's own reason (which names the field) stays under it as it is.
test("a file the parser rejects shows the translated sentence with the service's reason under it", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Parse detail");
  await showHistory(page);
  await page.setViewportSize({ width: 390, height: 844 });
  await page.locator("#select-sbom-btn").click();
  const broken = { bomFormat: "CycloneDX", specVersion: "1.5", version: 1, components: [{ type: "library", name: "a", version: 5 }] };
  await page.locator("#sbom-file-input").setInputFiles({ name: "broken.cdx.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(broken)) });
  await page.locator("#sbom-modal-preview-btn").click();
  const error = page.locator("#sbom-modal-step1-error");
  const sentence = error.locator(".failure-sentence");
  const detail = error.locator(".failure-detail");
  await expect(sentence).toHaveText("Could not read this CycloneDX SBOM: its content does not follow the CycloneDX format. Check the file and choose it again.");
  await expect(detail).toContainText("Error parsing CycloneDX SBOM");
  // The exact wording of the reason depends on the Go version the service was
  // built with; it names the field either way.
  await expect(detail).toContainText(/components.*version/);
  const reason = await detail.textContent();
  // The reason sits under the sentence and stays inside the message box.
  const boxes = await error.evaluate(el => {
    const rect = node => { const r = node.getBoundingClientRect(); return { top: r.top, bottom: r.bottom, right: r.right }; };
    return { box: rect(el), sentence: rect(el.querySelector(".failure-sentence")), detail: rect(el.querySelector(".failure-detail")),
      sideways: document.documentElement.scrollWidth > document.documentElement.clientWidth };
  });
  expect(boxes.detail.top).toBeGreaterThanOrEqual(boxes.sentence.bottom);
  expect(boxes.detail.right).toBeLessThanOrEqual(boxes.box.right);
  expect(boxes.sideways).toBe(false);

  // The dialog is modal: the language button is pressed by script.
  await page.locator("#lang-zh").evaluate(button => button.click());
  await expect(sentence).toHaveText("無法讀取此 CycloneDX SBOM：內容不符合 CycloneDX 格式。請檢查檔案後重新選擇。");
  await expect(detail).toHaveText(reason);

  // Another attempt clears both lines.
  await page.locator("#sbom-file-input").setInputFiles(sbom("lodash", "4.17.21"));
  await page.locator("#sbom-modal-preview-btn").click();
  await expect(page.locator("#sbom-preview-summary")).toBeVisible();
  await expect(error).toHaveText("");
});

// A component without a purl cannot be queried for vulnerabilities.
function unqueriedLibrary(name, version = "3.2.0") {
  return { type: "library", name, version, "bom-ref": name };
}

// Preview elements of the components that were not queried.
const queryNotice = page => page.locator("#sbom-query-notice");
const previewRow = (page, name) => page.locator("#sbom-preview-summary").getByRole("button", { name: new RegExp(`^${name}`) });

test("components that were not queried: partial notice, the mark in the preview and the reason in the details", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Not queried");
  // internal-billing uses the vulnerable component: it carries both markers.
  const file = cyclonedx("partial.cdx.json", [
    { type: "library", name: "fixture-remediation", version: "1.0.0", "bom-ref": "fixture-remediation", purl: "pkg:npm/fixture-remediation@1.0.0" },
    unqueriedLibrary("internal-billing"),
  ], [
    { ref: "root", dependsOn: ["fixture-remediation", "internal-billing"] },
    { ref: "fixture-remediation", dependsOn: [] },
    { ref: "internal-billing", dependsOn: ["fixture-remediation"] },
  ]);
  await openPreview(page, file, 2);

  // The counts of the queried component, then the notice (singular in English).
  const summary = page.locator("#sbom-preview-summary .sbom-summary");
  await expect(summary).toContainText("Vulnerabilities: 3");
  await expect(page.getByRole("list", { name: "Findings by severity" }).getByRole("listitem"))
    .toHaveText([/Critical\s+1/, /High\s+0/, /Medium\s+0/, /Low\s+1/, /None\s+0/, /Unknown\s+1/]);
  await expect(queryNotice(page)).toHaveText("1 component was not queried for vulnerabilities. It is marked Not queried in the list, and the counts above do not include it.");
  await expect(queryNotice(page)).toHaveClass(/status-msg-info/);
  await expect(previewRow(page, "internal-billing").locator(".query-mark")).toHaveText("Not queried");
  await expect(previewRow(page, "internal-billing").locator(".topology-status, .query-mark")).toHaveText(["Vulnerable dependency", "Not queried"]);
  await expect(previewRow(page, "fixture-remediation").locator(".query-mark")).toHaveCount(0);
  await expect(previewRow(page, "fixture-remediation")).toContainText("Known vulnerability");
  // Partial: the group headers keep their counts.
  await expect(page.locator("#sbom-preview-summary .topology-group-count").filter({ hasText: exactText("3 vulnerabilities") })).toHaveCount(1);

  // Its details: the mark instead of a count, the reason, no remediation.
  await previewRow(page, "internal-billing").click();
  const details = page.getByRole("dialog", { name: /^Component details for internal-billing/ });
  await expect(details).toBeVisible();
  await expect(details.locator(".cd-count-row .query-mark")).toHaveText("Not queried");
  await expect(details.locator(".cd-count")).toHaveCount(0);
  await expect(details.getByText("The SBOM has no package URL (purl) for this component, so it was not queried for vulnerabilities.")).toBeVisible();
  await expect(details.locator(".cd-remediation")).toHaveCount(0);
  await expect(details).not.toContainText("No vulnerabilities found for this component.");
  await details.getByRole("button", { name: "Back to preview results" }).click();
  await expect(details).toBeHidden();

  // The queried component keeps its count and remediation.
  await previewRow(page, "fixture-remediation").click();
  const queried = page.getByRole("dialog", { name: /^Component details for fixture-remediation/ });
  await expect(queried.locator(".cd-count")).toHaveText("3");
  await expect(queried.locator(".cd-remediation")).toHaveCount(1);
  await expect(queried.locator(".query-mark")).toHaveCount(0);
  await queried.getByRole("button", { name: "Back to preview results" }).click();

  // The texts follow the language.
  await switchLanguageBehindDialog(page, "zh");
  await expect(queryNotice(page)).toHaveText("1 個元件未查詢弱點，已在清單中標示「未查詢」；上方的弱點數量不含這些元件。");
  await expect(previewRow(page, "internal-billing").locator(".query-mark")).toHaveText("未查詢");
  await switchLanguageBehindDialog(page, "en");
  await expect(queryNotice(page)).toHaveText(/^1 component was not queried/);

  // Saved, the details of the version tab give the same reason.
  await savePreview(page, "Partial 1.0");
  await page.locator("#active-topology").getByRole("button", { name: "internal-billing" }).click();
  const drawer = page.locator("#component-drawer-content");
  await expect(drawer.locator(".cd-count-row .query-mark")).toHaveText("Not queried");
  await expect(drawer).toContainText("The SBOM has no package URL (purl) for this component, so it was not queried for vulnerabilities.");
  await expect(drawer.locator(".cd-remediation")).toHaveCount(0);
  await page.locator("#lang-zh").click();
  await expect(drawer.locator(".cd-count-row .query-mark")).toHaveText("未查詢");
  await expect(drawer).toContainText("SBOM 未提供此元件的套件識別碼（purl），因此未查詢弱點。");
});

test("nothing queried: the summary says so, every component carries the mark, and the version can be saved", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Nothing queried");
  const file = cyclonedx("unqueried.cdx.json", [unqueriedLibrary("internal-billing"), unqueriedLibrary("internal-ledger", "1.0.0")]);
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  // Every part of the preview stays inside the dialog.
  const outside = () => page.locator("#sbom-modal").evaluate(dialog => {
    const box = dialog.getBoundingClientRect();
    return [...dialog.querySelectorAll("#sbom-preview-summary *")].filter(el => {
      const r = el.getBoundingClientRect();
      return r.width > 0 && (r.right > box.right + 0.5 || r.left < box.left - 0.5);
    }).map(el => el.className || el.tagName);
  });
  await openPreview(page, file, 2);
  const summary = page.locator("#sbom-preview-summary .sbom-summary");
  await expect(summary).toContainText("Vulnerabilities: not queried");
  await expect(page.locator("#sbom-preview-summary .sbom-severity-list")).toHaveCount(0);
  await expect(queryNotice(page)).toHaveText("No component could be queried for vulnerabilities, so the counts do not mean there are none. You can still save this version.");
  await expect(queryNotice(page)).toHaveClass(/status-msg-warning/);
  await expect(page.locator("#sbom-preview-summary .topology-group-count")).toHaveText("Not queried");
  await expect(page.locator("#sbom-preview-summary .topology-row .query-mark")).toHaveText(["Not queried", "Not queried"]);
  await expect(page.locator("#sbom-modal-commit-btn")).toBeEnabled();

  await switchLanguageBehindDialog(page, "zh");
  await expect(summary).toContainText("弱點數量：未查詢");
  await expect(queryNotice(page)).toHaveText("無法查詢任何元件的弱點，弱點數量不代表沒有漏洞。仍可建立此版本。");
  await expect(page.locator("#sbom-preview-summary .topology-group-count")).toHaveText("未查詢");
  for (const width of [1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    expect(await overflow(), `not queried preview at ${width}`).toBeLessThanOrEqual(0);
    expect(await outside(), `not queried preview at ${width}`).toEqual([]);
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  await savePreview(page, "Unqueried 1.0");

  // A partial preview with a long English notice also fits on a phone.
  await page.locator("#lang-en").click();
  await openPreview(page, cyclonedx("partial-two.cdx.json", [
    { type: "library", name: "fixture-library", version: "1.0.0", "bom-ref": "fixture-library", purl: "pkg:npm/fixture-library@1.0.0" },
    unqueriedLibrary("internal-billing", "4.0.0"), unqueriedLibrary("internal-ledger", "2.0.0"),
  ]), 3);
  await expect(queryNotice(page)).toHaveText("2 components were not queried for vulnerabilities. They are marked Not queried in the list, and the counts above do not include them.");
  for (const width of [1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    expect(await overflow(), `partial preview at ${width}`).toBeLessThanOrEqual(0);
    expect(await outside(), `partial preview at ${width}`).toEqual([]);
  }
});

// The version actually used and a malicious-package advisory in the details of
// a version tab (mocked details, as the service returns them).
test("details show the version actually used and mark a malicious-package advisory", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Used version");
  await uploadTree(page, "R1");
  const components = {
    alpha: { name: "alpha", version: "UNKNOWN", effective_version: "0.0.8", licences: "MIT", vuln_number: 1,
      vulns: [{ id: "CVE-2025-13465", cvss_score: "5.3", epss: "0.0214" }] },
    beta: { name: "beta", version: "3.3.6", licences: "MIT", vuln_number: 2,
      vulns: [{ id: "MAL-2025-41190", summary: "Malicious code" }, { id: "GHSA-aaaa-bbbb-cccc", aliases: ["CVE-2024-1"], cvss_score: "5.0" }],
      remediation: { priority: "urgent", driver_id: "MAL-2025-41190", installed_confirmed: true, installed_version: "3.3.6",
        kev_status: "unlisted", driver_kev_status: "unlisted", malicious: true, covered: 0, total: 2 } },
  };
  await page.route("**/topology/component?*", route => {
    const name = new URL(route.request().url()).searchParams.get("component");
    return route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: components[name] }) });
  });
  await page.route("**/topology/component/vuln-dep?*", route => route.fulfill({ contentType: "application/json", body: JSON.stringify({ data: [] }) }));
  await page.getByRole("tab", { name: "R1", exact: true }).click();
  const topology = page.locator("#active-topology");
  const drawer = page.locator("#component-drawer");
  const content = page.locator("#component-drawer-content");
  const versionField = content.locator(".cd-info-item").filter({ has: page.locator(".cd-info-label", { hasText: /^(Version|版本)$/ }) });

  // The version actually used in the title and the field, the declared placeholder under it.
  await topology.getByRole("button", { name: "alpha", exact: true }).click();
  await expect(page.locator("#component-drawer-title")).toHaveText("Component details for alpha (Version: R1 · 0.0.8)");
  await expect(versionField.locator(".cd-info-value")).toHaveText("0.0.8");
  await expect(versionField.locator(".cd-info-note")).toHaveText("Declared as UNKNOWN");
  await page.locator("#lang-zh").click();
  await expect(versionField.locator(".cd-info-note")).toHaveText("宣告為 UNKNOWN");
  await expect(page.locator("#component-drawer-title")).toHaveText("元件詳細資訊：alpha（版本：R1 · 0.0.8）");

  // The malicious advisory: the mark row under the label, the single confirm sentence, the mark in its row only.
  await topology.getByRole("button", { name: "beta", exact: true }).click();
  const remediation = content.locator(".cd-remediation");
  await expect(remediation.locator(".remediation-label")).toHaveText("立即處理");
  await expect(remediation.getByRole("heading", { name: "處理方式", exact: true })).toBeVisible();
  await expect(remediation.getByRole("heading", { name: "如何確認完成", exact: true })).toHaveCount(0);
  await expect(remediation.locator(".cd-malicious")).toHaveText(/^\s*惡意套件\s+MAL-2025-41190\s*$/);
  await expect(remediation).toContainText("此版本經公告含有惡意程式碼。請停止使用並移除，改用未受影響的版本或其他套件，並檢查曾安裝此版本的環境是否受到影響。");
  await expect(remediation).toContainText("決定順位的弱點：MAL-2025-41190 · 惡意套件");
  await expect(remediation).not.toContainText("驗測後匯入新版 SBOM");
  const rows = content.locator(".cd-vuln-header");
  await expect(rows.nth(0).locator(".malicious-mark")).toHaveText("惡意套件");
  await expect(rows.nth(1).locator(".malicious-mark")).toHaveCount(0);
  await expect(versionField.locator(".cd-info-note")).toHaveCount(0);
  // Not by colour alone: the mark has a shape beside its word.
  const icon = await rows.nth(0).locator(".malicious-mark").evaluate(el => {
    const style = getComputedStyle(el, "::before");
    return { width: style.width, mask: style.maskImage || style.webkitMaskImage };
  });
  expect(icon.width).toBe("14px");
  expect(icon.mask).toContain("svg");
  await page.locator("#lang-en").click();
  await expect(remediation.locator(".cd-malicious")).toHaveText(/^\s*Malicious package\s+MAL-2025-41190\s*$/);
  await expect(remediation.locator(".remediation-label")).toHaveText("Act immediately");
  await expect(remediation).toContainText("This version is reported to contain malicious code. Stop using it and remove it, switch to an unaffected version or another package, and check the systems where it was installed.");
  await expect(rows.nth(0)).toContainText("Malicious package");

  // Phone widths: no sideways scroll, in the sheet as well.
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  const sheetOverflow = () => content.evaluate(el => el.scrollWidth - el.clientWidth);
  for (const width of [1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    await expect(drawer).toBeVisible();
    // The drawer becomes a sheet when the width crosses the phone breakpoint;
    // measure once the layout has settled.
    await expect.poll(overflow, { message: `malicious details at ${width}` }).toBeLessThanOrEqual(0);
    await expect.poll(sheetOverflow, { message: `malicious details sheet at ${width}` }).toBeLessThanOrEqual(0);
  }
  await page.keyboard.press("Escape");
  await topology.getByRole("button", { name: "alpha", exact: true }).click();
  await expect(versionField.locator(".cd-info-note")).toHaveText("Declared as UNKNOWN");
  await expect.poll(sheetOverflow, { message: "used version at 320" }).toBeLessThanOrEqual(0);
});

// How the file was read: the service's real preview of a CycloneDX 1.8 file,
// of a file without dependency relations, and of a placeholder version.
test("the import preview says when a file was read as an older CycloneDX version or has no dependency relations", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Read notices");
  const spec = page.locator("#sbom-spec-notice");
  const noDeps = page.locator("#sbom-dependency-notice");
  const notices = page.locator("#sbom-preview-summary > .status-msg");
  const library = (name, version = "1.0.0", purlVersion = version) => ({ type: "library", name, version, "bom-ref": name, purl: `pkg:npm/${name}@${purlVersion}` });

  // A CycloneDX 1.8 file with a component that cannot be queried: the spec notice comes first.
  const file = cyclonedx("cyclonedx-1.8.cdx.json", [library("fixture-library"), unqueriedLibrary("internal-billing")]);
  const doc = JSON.parse(file.buffer.toString());
  doc.specVersion = "1.8";
  file.buffer = Buffer.from(JSON.stringify(doc));
  await openPreview(page, file, 2);
  await expect(spec).toHaveText("This file declares CycloneDX 1.8 and was read as CycloneDX 1.7; fields added after CycloneDX 1.7 were not read.");
  await expect(spec).toHaveClass(/status-msg-info/);
  expect(await notices.evaluateAll(list => list.map(el => el.id))).toEqual(["sbom-spec-notice", "sbom-query-notice"]);
  await expect(noDeps).toHaveCount(0);
  await switchLanguageBehindDialog(page, "zh");
  await expect(spec).toHaveText("此檔案宣告為 CycloneDX 1.8，已依 CycloneDX 1.7 讀取；CycloneDX 1.7 之後新增的欄位未讀取。");
  const overflow = () => page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  for (const width of [1024, 390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    expect(await overflow(), `spec notice at ${width}`).toBeLessThanOrEqual(0);
    expect(await spec.evaluate(el => el.scrollWidth - el.clientWidth), `spec notice text at ${width}`).toBeLessThanOrEqual(0);
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  await switchLanguageBehindDialog(page, "en");
  await page.keyboard.press("Escape");
  await expect(page.locator("#sbom-modal")).toBeHidden();

  // No dependency relations, and a placeholder version whose purl names the version used.
  const flat = cyclonedx("flat.cdx.json", [library("fixture-library"), library("fixture-remediation", "UNKNOWN", "1.0.0")]);
  const flatDoc = JSON.parse(flat.buffer.toString());
  delete flatDoc.dependencies;
  flat.buffer = Buffer.from(JSON.stringify(flatDoc));
  await openPreview(page, flat, 2);
  await expect(noDeps).toHaveText("This SBOM has no dependency relationships, so all components are listed as directly used.");
  await expect(noDeps).toHaveClass(/status-msg-info/);
  await expect(spec).toHaveCount(0);
  await switchLanguageBehindDialog(page, "zh");
  await expect(noDeps).toHaveText("此 SBOM 未提供相依關係，所有元件皆列為直接使用之元件。");
  await switchLanguageBehindDialog(page, "en");
  for (const width of [390, 320]) {
    await page.setViewportSize({ width, height: 800 });
    expect(await overflow(), `no-dependency notice at ${width}`).toBeLessThanOrEqual(0);
  }
  await page.setViewportSize({ width: 1280, height: 800 });

  await page.locator("#sbom-preview-summary").getByRole("button", { name: /^fixture-remediation/ }).click();
  const details = page.getByRole("dialog", { name: /^Component details for fixture-remediation/ });
  await expect(details).toBeVisible();
  await expect(page.locator("#component-modal-title")).toHaveText("Component details for fixture-remediation (Preview: flat.cdx.json · 1.0.0)");
  const versionField = details.locator(".cd-info-item").filter({ has: page.locator(".cd-info-label", { hasText: /^Version$/ }) });
  await expect(versionField.locator(".cd-info-value")).toHaveText("1.0.0");
  await expect(versionField.locator(".cd-info-note")).toHaveText("Declared as UNKNOWN");
  await switchLanguageBehindDialog(page, "zh");
  await expect(versionField.locator(".cd-info-note")).toHaveText("宣告為 UNKNOWN");
  await switchLanguageBehindDialog(page, "en");
  await details.getByRole("button", { name: "Back to preview results" }).click();
  await expect(details).toBeHidden();
  // A component with a real version keeps it, without a note.
  await page.locator("#sbom-preview-summary").getByRole("button", { name: /^fixture-library/ }).click();
  const plain = page.getByRole("dialog", { name: /^Component details for fixture-library/ });
  await expect(plain.locator(".cd-info-note")).toHaveCount(0);
});

test("the drawer opens beside the list only where the list keeps its width, and is never modal in a hidden view", async ({ page, service }) => {
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto(service.url);
  await createProject(page, "Drawer modes");
  await uploadTree(page, "R1");
  const list = page.locator("#active-topology");
  const drawer = page.locator("#component-drawer");
  const isModal = () => drawer.evaluate(el => el.matches(":modal"));
  const paneWidth = () => page.locator(".topology-pane").evaluate(el => Math.round(el.getBoundingClientRect().width));
  await list.getByRole("button", { name: "alpha", exact: true }).click();
  await expect(drawer).toBeVisible();
  expect(await isModal()).toBe(false);

  // Beside the list while the list keeps 360px: with the rail down to 888px,
  // with the expanded sidebar at 1100px.
  for (const width of [1100, 1099, 900, 888]) {
    await page.setViewportSize({ width, height: 800 });
    await expect.poll(isModal, { message: `beside at ${width}` }).toBe(false);
    expect(await paneWidth(), `list width at ${width}`).toBeGreaterThanOrEqual(360);
  }
  // Narrower: a full-width sheet over the list, which keeps its own width.
  for (const width of [887, 768, 640, 390]) {
    await page.setViewportSize({ width, height: 800 });
    await expect.poll(isModal, { message: `sheet at ${width}` }).toBe(true);
    expect(Math.round((await drawer.boundingBox()).width)).toBe(width);
  }
  await page.setViewportSize({ width: 1280, height: 800 });
  await expect.poll(isModal).toBe(false);
  await expect(page.locator("#component-drawer-content")).toContainText("alpha");

  // Another view, then a narrow window: the drawer stays out of the way and the
  // view that is shown can be used.
  await page.locator("#main-tab-diff").click();
  await expect(page.locator("#panel-diff")).toBeVisible();
  await page.setViewportSize({ width: 600, height: 800 });
  await expect(page.locator("dialog:modal")).toHaveCount(0);
  await page.locator("#diff-select-a").focus();
  await expect(page.locator("#diff-select-a")).toBeFocused();
  // Back in the analysis the open drawer is the sheet, and closing it frees the list.
  await page.getByRole("button", { name: "Open navigation menu" }).click();
  await page.locator("#main-tab-analysis").click();
  await expect.poll(isModal).toBe(true);
  await expect(page.locator("#component-drawer-content")).toContainText("alpha");
  await page.keyboard.press("Escape");
  await expect(drawer).toBeHidden();
  await expect(list.getByRole("button", { name: "alpha", exact: true })).toBeVisible();

  // With the sheet open, Back closes the sheet and stays in the analysis; the
  // next Back goes to the tutorial.
  await openNavDrawer(page);
  await page.locator("#tutorial-btn").click();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await openNavDrawer(page);
  await page.locator("#main-tab-analysis").click();
  await list.getByRole("button", { name: "alpha", exact: true }).click();
  await expect.poll(isModal).toBe(true);
  await page.goBack();
  await expect(drawer).toBeHidden();
  await expect(page.locator("#panel-analysis")).toBeVisible();
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await page.goBack();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
  await expect(page.locator("dialog:modal")).toHaveCount(0);
});

test("Back with a dialog open dismisses the dialog and keeps the view", async ({ page, service }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await createProject(page, "Back and dialogs");
  await upload(page, sbom("back-fixture", "1.0.0"), "Alpha");
  await showHistory(page);
  await openTutorial(page);
  await page.locator("#main-tab-analysis").click();
  await expect(page.locator("#panel-analysis")).toBeVisible();

  // The import dialog: Back closes it, the analysis stays, focus returns to its button.
  await page.locator("#select-sbom-btn").click();
  await expect(page.locator("#sbom-modal")).toBeVisible();
  await page.goBack();
  await expect(page.locator("#sbom-modal")).toBeHidden();
  await expect(page.locator("#panel-analysis")).toBeVisible();
  await expect(page).toHaveURL(new URL("/", service.url).href);
  await expect(page.locator("#select-sbom-btn")).toBeFocused();

  // A version dialog that is busy stays; once it is free, Back closes it.
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/projects/*/sboms/Alpha", async route => {
    if (route.request().method() === "DELETE") { await held; return route.fulfill({ status: 500, json: { error: "held" } }); }
    return route.continue();
  });
  await rowMenuAction(page, "Alpha", "Delete");
  const dialog = page.getByRole("dialog", { name: /Delete/ });
  await expect(dialog).toBeVisible();
  await dialog.getByRole("button", { name: /^Delete/ }).click();
  await expect(dialog).toHaveAttribute("aria-busy", "true");
  await page.goBack();
  await expect(dialog).toBeVisible();
  await expect(page.locator("#panel-analysis")).toBeVisible();
  // The request fails: the dialog closes by itself with the failure shown in the list.
  release();
  await expect(dialog).toBeHidden();
  await expect(page.locator("#panel-analysis")).toBeVisible();
  // Without a dialog, Back goes to the tutorial as before.
  await page.goBack();
  await expect(page.locator("#panel-tutorial")).toBeVisible();
});

test("a change of sidebar layout closes open menus and keeps focus on a control that is shown", async ({ page, service }) => {
  await page.setViewportSize({ width: 900, height: 800 });
  await page.goto(service.url);
  await createProject(page, "Menus and widths");
  const toggle = page.locator("#sidebar-toggle");

  // The rail's language menu, then the expanded sidebar (its button is gone there).
  await page.locator("#language-menu-btn").click();
  await expect(page.locator("#language-menu")).toBeVisible();
  await page.setViewportSize({ width: 1300, height: 800 });
  await expect(page.locator("#language-menu")).toBeHidden();
  await expect(toggle).toBeFocused();

  // The project menu in the expanded sidebar, then the rail: closed, not left
  // hanging where the switcher was.
  await page.locator("#project-menu-btn").click();
  await expect(page.locator("#project-menu")).toBeVisible();
  await page.setViewportSize({ width: 900, height: 800 });
  await expect(page.locator("#project-menu")).toBeHidden();
  await expect(page.locator("#project-menu-btn")).toHaveAttribute("aria-expanded", "false");
  await expect(toggle).toBeFocused();

  // The rail's project menu, then phone width (the switcher is in the closed drawer).
  await page.locator("#project-menu-btn").click();
  await expect(page.locator("#project-menu")).toBeVisible();
  await page.setViewportSize({ width: 500, height: 800 });
  await expect(page.locator("#project-menu")).toBeHidden();
  await expect(toggle).toBeFocused();

  // Without a menu: a focused control that the new layout hides hands focus to
  // the sidebar button; a control that stays keeps it, and so does a width
  // change inside one layout.
  // The sidebar button names the layout in force; waiting for that name makes
  // sure the browser has reported the first width before the second follows
  // (WebKit compares widths once per frame, so two changes inside one frame
  // count as one).
  const layoutName = width => (width < 640 ? "Open navigation menu" : width < 1100 ? "Expand sidebar" : "Collapse sidebar");
  for (const [from, to, control] of [[1440, 390, "#main-tab-diff"], [1440, 600, "#tutorial-btn"], [1000, 1440, "#language-menu-btn"], [1200, 1000, "#lang-zh"]]) {
    await page.setViewportSize({ width: from, height: 800 });
    await expect(toggle).toHaveAccessibleName(layoutName(from));
    await page.locator(control).focus();
    await page.setViewportSize({ width: to, height: 800 });
    await expect(page.locator(control), `${control} at ${to}`).toBeHidden();
    await expect(toggle, `${control}: ${from} → ${to}`).toBeFocused();
  }
  await page.setViewportSize({ width: 1440, height: 800 });
  await page.locator("#main-tab-diff").focus();
  await page.setViewportSize({ width: 1300, height: 800 });
  await expect(page.locator("#main-tab-diff")).toBeFocused();
  await page.setViewportSize({ width: 1000, height: 800 });
  await expect(page.locator("#main-tab-diff")).toBeFocused();
});

test("search results follow a version that is renamed, removed or added", async ({ page, service }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await createProject(page, "Search follows versions");
  await upload(page, sbom("follow-fixture", "1.0.0"), "Alpha");
  await showHistory(page);
  const input = page.locator("#search-input");
  const rows = page.locator('#search-results [data-action="show-component"]');
  await input.fill("follow-fixture");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toHaveAttribute("data-sbom", "Alpha");

  // Renamed: the hit names the new version, and opens.
  await rowMenuAction(page, "Alpha", "Rename");
  const rename = page.getByRole("dialog", { name: /Rename/ });
  await rename.getByRole("textbox").fill("Beta");
  await rename.getByRole("button", { name: /^(Rename|Save)/ }).click();
  await expect(rename).toBeHidden();
  await input.focus();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toHaveAttribute("data-sbom", "Beta");
  await rows.first().click();
  await expect(page.locator("#component-modal")).toContainText("follow-fixture");
  await expect(page.locator("#component-modal .status-msg-error")).toHaveCount(0);
  await page.keyboard.press("Escape");

  // Added: a second hit.
  await page.keyboard.press("Escape");
  await input.fill("follow-fixture");
  await expect(rows).toHaveCount(1);
  await page.keyboard.press("Tab");
  await showHistory(page);
  await upload(page, sbom("follow-fixture", "2.0.0"), "Gamma");
  await input.focus();
  await expect(rows).toHaveCount(2);

  // Removed: its hit goes.
  await showHistory(page);
  await rowMenuAction(page, "Gamma", "Delete");
  const remove = page.getByRole("dialog", { name: /Delete/ });
  await remove.getByRole("button", { name: /^Delete/ }).click();
  await expect(remove).toBeHidden();
  await input.focus();
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toHaveAttribute("data-sbom", "Beta");
});

test("the import dialog stays open while the version is being created", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Import stays");
  await openPreview(page, sbom("stay-fixture", "1.0.0"));
  let release;
  let status = 500;
  const held = () => new Promise(resolve => { release = resolve; });
  let gate = held();
  await page.route("**/projects/*/sboms", async route => {
    if (route.request().method() !== "POST") return route.continue();
    await gate;
    return status === 500 ? route.fulfill({ status: 500, json: { error: "held", code: "INTERNAL_ERROR" } }) : route.continue();
  });
  const dialog = page.locator("#sbom-modal");
  const close = dialog.locator("#sbom-modal-step2 [data-sbom-close]");
  await page.locator("#sbom-version-input").fill("Alpha");
  await page.locator("#sbom-modal-commit-btn").click();
  await expect(page.locator("#sbom-modal-commit-btn")).toBeDisabled();
  // Neither the close button nor Esc dismisses it, so a failure is seen.
  await expect(close).toBeDisabled();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeVisible();
  release();
  await expect(page.locator("#sbom-modal-step2-error")).toBeVisible();
  await expect(close).toBeEnabled();
  // The second attempt succeeds and the dialog closes by itself.
  status = 200;
  gate = held();
  await page.locator("#sbom-modal-commit-btn").click();
  await expect(close).toBeDisabled();
  release();
  await expect(dialog).toBeHidden();
  await expect(page.getByRole("tab", { name: "Alpha", exact: true })).toHaveAttribute("aria-selected", "true");
});

test("the drawer keeps one mode where the page's scrollbar would tip it over", async ({ playwright, browserName, service }) => {
  // Headless Chromium hides scrollbars; this window shows them, as Windows and
  // Linux desktops do (on macOS the test is skipped, see below). Beside the list the drawer makes the page long enough to
  // scroll, which takes 15px from the list: the mode must not follow that.
  test.skip(browserName !== "chromium", "needs Chromium's switch for visible scrollbars");
  const browser = await playwright.chromium.launch({
    ignoreDefaultArgs: ["--hide-scrollbars"], channel: process.env.EX_SBOM_E2E_CHROME_CHANNEL || undefined,
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1280, height: 700 }, locale: "en-US" });
    await useLocalAssets(context);
    const page = await context.newPage();
    await page.goto(service.url);
    // macOS draws scrollbars over the page, where they take no width; there is nothing to test then.
    const scrollbarWidth = await page.evaluate(() => {
      const box = document.createElement("div");
      box.style.cssText = "position:absolute;visibility:hidden;overflow:scroll;inline-size:100px;block-size:100px";
      document.body.append(box);
      const width = box.offsetWidth - box.clientWidth;
      box.remove();
      return width;
    });
    test.skip(scrollbarWidth === 0, "scrollbars take no width on this system");
    await createProject(page, "Scrollbar and drawer");
    await uploadTree(page, "R1");
    const drawer = page.locator("#component-drawer");
    for (const width of [888, 894, 900]) {
      await page.keyboard.press("Escape");
      // A low window: the drawer's content is taller than the list, so the page scrolls.
      await page.setViewportSize({ width, height: 360 });
      await page.locator("#active-topology").getByRole("button", { name: "alpha", exact: true }).click();
      await expect(drawer).toBeVisible();
      await drawer.evaluate(el => { window.__closes = 0; el.addEventListener("close", () => window.__closes++); });
      await page.waitForTimeout(600);
      const seen = await page.evaluate(() => ({
        closes: window.__closes, modal: document.querySelector("#component-drawer").matches(":modal"),
        scrollbar: window.innerWidth - document.documentElement.clientWidth,
      }));
      expect(seen, `at ${width}`).toEqual({ closes: 0, modal: false, scrollbar: expect.any(Number) });
      expect(seen.scrollbar, `a page scrollbar shows at ${width}`).toBeGreaterThan(0);
    }
  } finally {
    await browser.close();
  }
});

test("Back and Forward return to the view each history entry showed", async ({ page, service }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(service.url);
  await createProject(page, "History project");
  await upload(page, sbom("history-fixture", "1.0.0"), "Alpha");
  await upload(page, sbom("history-fixture", "2.0.0"), "Beta");
  const shown = async () => {
    for (const id of ["analysis", "diff", "tutorial"]) if (await page.locator(`#panel-${id}`).isVisible()) return id;
    return "none";
  };

  // Compare → Tutorial → Analysis; Back twice ends on Compare, not on the view shown last.
  await page.locator("#main-tab-diff").click();
  await openTutorial(page);
  await page.locator("#main-tab-analysis").click();
  await expect.poll(shown).toBe("analysis");
  await page.goBack();
  await expect.poll(shown).toBe("tutorial");
  await expect(page).toHaveURL(new URL("/#tutorial", service.url).href);
  await page.goBack();
  await expect.poll(shown).toBe("diff");
  await expect(page.locator("#main-tab-diff")).toHaveAttribute("aria-pressed", "true");
  await expect(page).toHaveURL(new URL("/", service.url).href);
  // Forward twice: the tutorial, then the analysis.
  await page.goForward();
  await expect.poll(shown).toBe("tutorial");
  await page.goForward();
  await expect.poll(shown).toBe("analysis");
  await expect(page.locator("#main-tab-analysis")).toHaveAttribute("aria-pressed", "true");
  // Two entries at once, between two views outside the tutorial.
  await page.evaluate(() => history.go(-2));
  await expect.poll(shown).toBe("diff");
});

test("the project menu opened before the list has loaded fills in when it arrives", async ({ page, service }) => {
  await page.goto(service.url);
  const id = await createProject(page, "Late list");
  let release;
  const held = new Promise(resolve => { release = resolve; });
  await page.route("**/projects", async route => {
    if (route.request().method() === "GET") await held;
    await route.continue();
  });
  await page.reload({ waitUntil: "commit" });
  // The page's script has started (the switcher is a menu button) while the list is still on its way.
  const button = page.locator('#project-menu-btn[aria-haspopup="menu"]');
  await button.focus();
  await page.keyboard.press("Enter");
  const menu = page.locator("#project-menu");
  await expect(menu).toBeVisible();
  await expect(menu.locator("[data-project-id]")).toHaveCount(0);
  const focusedBefore = await page.evaluate(() => document.activeElement?.closest("#project-menu") !== null);
  expect(focusedBefore).toBe(true);
  const create = menu.locator('[data-action="create"]');
  await expect(create).toBeFocused();
  release();
  await expect(menu.locator(`[data-project-id="${id}"]`)).toBeVisible();
  // Focus stays on the same item (not on whichever item took its place), and
  // the new item can be chosen.
  await expect(create).toBeFocused();
  await menu.locator(`[data-project-id="${id}"]`).click();
  await expect(loadedProject(page)).toHaveText("Late list");

  // The list is there but the project itself is still loading: the open menu
  // gains 「重新命名專案」 and 「刪除專案」 when it arrives, and the view chosen
  // meanwhile is not replaced by the analysis.
  await page.unroute("**/projects");
  let releaseProject;
  const heldProject = new Promise(resolve => { releaseProject = resolve; });
  await page.route(/\/projects\/\d+$/, async route => {
    if (route.request().method() === "GET") await heldProject;
    await route.continue();
  });
  await page.reload();
  await button.click();
  await menu.locator(`[data-project-id="${id}"]`).click();
  await expect(page.locator("#project-menu-btn-text")).toHaveText("Late list");
  await page.locator("#main-tab-diff").click();
  // Nothing is said about its versions before they are known.
  await expect(page.locator("#diff-result")).toHaveText("");
  await button.click();
  await expect(menu.locator(`[data-project-id="${id}"]`)).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: "Rename project" })).toHaveCount(0);
  releaseProject();
  await expect(menu.getByRole("menuitem", { name: "Rename project" })).toBeVisible();
  await expect(menu.getByRole("menuitem", { name: "Delete project" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator("#panel-diff")).toBeVisible();
  await expect(page.locator("#main-tab-diff")).toHaveAttribute("aria-pressed", "true");
  await expect(page.locator("#panel-analysis")).toBeHidden();
  await expect(page.locator("#diff-result")).toHaveText("At least two versions are needed to compare.");
});
