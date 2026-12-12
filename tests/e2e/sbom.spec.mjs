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

function sbom(component, version, purl = `pkg:npm/${component}@${version}`) {
  return {
    name: `${component}.json`,
    mimeType: "application/json",
    buffer: Buffer.from(JSON.stringify({
      bomFormat: "CycloneDX",
      specVersion: "1.6",
      version: 1,
      metadata: { component: { type: "application", name: "fixture", "bom-ref": "root" } },
      components: [{
        type: "library", name: component, version, "bom-ref": component,
        purl,
      }],
      dependencies: [{ ref: "root", dependsOn: [component] }, { ref: component, dependsOn: [] }],
    })),
  };
}

// Chooses an action of the project menu by its visible text.
async function projectMenuAction(page, name) {
  await page.locator("#project-menu-btn").click();
  await page.locator("#project-menu").getByRole("menuitem", { name, exact: true }).click();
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

async function openPreview(page, file) {
  // 「新增版本」 sits in the version history card.
  await showHistory(page);
  await page.locator("#select-sbom-btn").click();
  await page.locator("#sbom-file-input").setInputFiles(file);
  await page.locator("#sbom-modal-preview-btn").click();
  const preview = page.locator("#sbom-preview-summary");
  await expect(preview).toContainText(/(?:元件數量|Components?)[:：]?\s*1\b/i);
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
    await page.locator("#lang-" + language).click();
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
  await expect(versionRow(page, "First release").locator(".version-load-btn")).toHaveAccessibleName(/開啟/);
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
  await expect(page.locator("#diff-result")).toContainText("fixture-library");
  const comparison = page.getByRole("region", { name: /Version comparison at dependency level/ }).first();
  await expect(comparison.getByRole("columnheader", { name: "Before" })).toBeVisible();
  await expect(comparison.getByRole("columnheader", { name: "After" })).toBeVisible();
  const diffSummary = page.locator("#diff-result summary").first();
  await diffSummary.focus();
  await page.keyboard.press("Enter");
  await expect(comparison).toBeHidden();
  await expect(diffSummary).toBeFocused();
  await page.keyboard.press("Enter");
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
  await page.locator("#tutorial-btn").click();
  await expect(page).toHaveURL(/\/tutorial$/);
  await expect(html).toHaveAttribute("lang", "zh-Hant");
  await page.reload();
  await expect(html).toHaveAttribute("lang", "zh-Hant");
  await expect(page.locator("#lang-zh")).toHaveAttribute("aria-pressed", "true");
  await page.locator("#lang-en").click();
  await page.locator("#back-btn").click();
  await expect(page).toHaveURL(new URL("/", service.url).href);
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

  await page.getByRole("button", { name: "正體中文" }).click();
  await expect(page.getByRole("searchbox", { name: "搜尋元件或 CVE" })).toBeVisible();
  const switcher = page.getByRole("button", { name: "專案：default", exact: true });
  await expect(switcher).toBeVisible();
  await projectMenuAction(page, "新增專案");
  await expect(page.getByRole("dialog", { name: "新增專案" }).getByRole("textbox", { name: "專案名稱", exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(switcher).toBeFocused();
  await page.getByRole("link", { name: "操作教學" }).click();
  await expect(page).toHaveTitle("ex-sbom · 操作教學");
  await expect(main.getByRole("heading", { level: 1, name: "ex-sbom 操作教學" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "網站導覽" })).toBeVisible();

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
  await expect(open).toHaveText("開啟分析");
  await expect(open).toHaveAccessibleName(/^開啟分析.*Before/);
});

test("preserves comparison disclosures and horizontal scroll when translating", async ({ page, service }) => {
  await page.goto(service.url);
  await createProject(page, "Comparison state");
  await upload(page, sbom("diff-fixture", "1.0.0"), "Before");
  await upload(page, sbom("diff-fixture", "2.0.0"), "After");
  await page.locator("#main-tab-diff").click();
  await page.addStyleTag({ content: "#diff-result [role=region]{width:160px;overflow-x:auto} #diff-result table{min-width:600px}" });
  await page.locator("#diff-select-a").selectOption("Before");
  await page.locator("#diff-select-b").selectOption("After");
  await page.locator("#diff-compare-btn").click();
  const region = page.locator("#diff-result [role=region]").first();
  await expect(region).toBeVisible();
  const scroll = await region.evaluate(el => { el.scrollLeft = 90; return el.scrollLeft; });
  expect(scroll).toBeGreaterThan(0);
  await page.locator("#lang-zh").click();
  expect(await region.evaluate(el => el.scrollLeft)).toBe(scroll);
  await page.locator("#diff-result summary").first().click();
  await expect(region).toBeHidden();
  await page.locator("#lang-en").click();
  await expect(region).toBeHidden();
  await page.locator("#diff-result summary").first().click();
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
    await page.locator("#lang-" + lang).click();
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
  await expect(advice).toContainText("No verified version");
  await expect(advice).not.toContainText("v1.2.4");
  await expect(details).toContainText("v1.2.4");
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
  await expect(error).toHaveText("Please select two different SBOMs");
  await expect(compare).toBeFocused();
  await page.locator("#lang-zh").click();
  await expect(error).toHaveText("請選擇兩個不同的 SBOM");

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
  await createProject(page, "Version history region");
  await upload(page, sbom("history-fixture", "1.0.0"), "First release");
  await showHistory(page);
  await page.addStyleTag({ content: "#version-history-list table { min-width: 600px; }" });
  const tableRegion = page.getByRole("region", { name: "Version History", exact: true });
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
  await page.locator("#lang-zh").click();
  const translatedRegion = page.getByRole("region", { name: "版本歷程", exact: true });
  await expect(translatedRegion.getByRole("table")).toBeVisible();
  await expect.poll(() => translatedRegion.evaluate(el => el.scrollLeft)).toBe(position);
  await page.locator("#lang-en").click();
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
  // The design's message replaces the server text; adding a version stays possible.
  await expect(history.getByRole("alert")).toHaveText("無法載入版本，請再試一次。");
  await expect(history.getByRole("button", { name: "重試" })).toBeVisible();
  await expect(add).toBeEnabled();
  await page.locator("#lang-en").click();
  await expect(history.getByRole("alert")).toHaveText("Could not load versions. Please try again.");
  await expect(history.getByRole("button", { name: "Retry" })).toBeVisible();
  await expect(history).not.toContainText("Failure");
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
  await expect(page.getByRole("heading", { name: "Version History", level: 2 })).toBeFocused();
  await expect(history).toHaveText("No versions yet. Add a version to start analysis.");
  await expect(count).toBeHidden();
  await expect(page.locator("#select-sbom-btn")).toBeEnabled();
  await page.locator("#lang-zh").click();
  await expect(history).toHaveText("尚無版本，請先新增版本。");
});

test("opens versions in one tab bar and keeps the breadcrumb in step", async ({ page, service, browserName }) => {
  await page.goto(service.url);
  await createProject(page, "Tab fixtures");
  await upload(page, sbom("alpha-library", "1.0.0"), "Alpha");
  await upload(page, sbom("beta-library", "1.0.0"), "Beta");
  const crumb = page.getByRole("navigation", { name: "Breadcrumb" });
  const tabs = page.getByRole("tablist", { name: "SBOM Analysis" });
  const historyTab = tabs.getByRole("tab", { name: "Version History" });
  const alpha = tabs.getByRole("tab", { name: "Alpha", exact: true });
  const beta = tabs.getByRole("tab", { name: "Beta", exact: true });
  const content = page.locator("#tab-content");
  await expect(crumb).toHaveText(/Tab fixtures\s*›?\s*SBOM Analysis\s*›?\s*Beta/);
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Beta");

  // Mouse: the history tab, then 「開啟分析」 re-selects an open version.
  await historyTab.click();
  await expect(page.getByRole("tabpanel", { name: "Version History" })).toBeVisible();
  await expect(content).toBeHidden();
  await expect(page.locator("#version-history-count")).toHaveText("2 versions");
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Version History");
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
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Version History");

  // Language: breadcrumb, tab list name and count follow.
  await page.locator("#lang-zh").click();
  const zhCrumb = page.getByRole("navigation", { name: "目前位置" });
  await expect(zhCrumb).toHaveText(/Tab fixtures\s*›?\s*SBOM 分析\s*›?\s*版本歷程/);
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
  await expect(crumb.locator("[aria-current='page']")).toHaveText("Version History");

  // Switching project closes the version tabs and returns to the history tab.
  await versionRow(page, "Beta").locator(".version-load-btn").click();
  await expect(beta).toHaveAttribute("aria-selected", "true");
  await createProject(page, "Empty fixtures");
  await expect(tabs.getByRole("tab")).toHaveCount(1);
  await expect(historyTab).toHaveAttribute("aria-selected", "true");
  await expect(crumb).toHaveText(/Empty fixtures\s*›?\s*SBOM Analysis\s*›?\s*Version History/);
  await expect(page.locator("#version-history-list")).toHaveText("No versions yet. Add a version to start analysis.");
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
  const downloadEvent = page.waitForEvent("download");
  await rowMenuAction(page, "Beta", "Download PDF Report");
  const download = await downloadEvent;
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
  await expect(notice.getByRole("alert")).toHaveText("無法刪除版本：找不到此版本，可能已被刪除。請重新載入版本清單。");
  const reload = notice.getByRole("button", { name: "重新載入" });
  await expect(reload).toBeFocused();
  await expect(notice.locator("b")).toHaveCount(0);
  await page.locator("#lang-en").click();
  await expect(notice.getByRole("alert")).toHaveText(/^Could not delete the version: it could not be found/);
  await notice.getByRole("button", { name: "Reload" }).click();
  await expect(notice).toBeEmpty();
  await expect(page.getByRole("heading", { name: "Version History", level: 2 })).toBeFocused();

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
  await expect(page.locator("#version-history-list")).toHaveText("No versions yet. Add a version to start analysis.");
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

  // Duplicate name: the message names it, the field is marked and focused.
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
  await expect(error).toHaveText("找不到此專案，可能已被刪除。請重新選擇專案。");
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
  await expect(page.locator("#version-history-list")).toHaveText("尚無版本，請先新增版本。");
  await expect(page.locator("#project-menu-btn")).toBeFocused();
});
