import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

test("tutorial.html inline scripts compile cleanly and align LEV docs", () => {
  const htmlPath = path.resolve(import.meta.dirname, "../../templates/tutorial.html");
  const html = fs.readFileSync(htmlPath, "utf8");

  const scripts = [...html.matchAll(/<script(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi)];
  assert.ok(scripts.length > 0, "expected at least one inline <script> in tutorial.html");
  for (const [, code] of scripts) {
    assert.doesNotThrow(() => new Function(code), "inline script must be valid JavaScript");
  }

  const enMatch = html.match(/en:\s*\{[\s\S]*?LEVExplain:\s*([\s\S]*?),\n\s*ThingsYouNeedToKnow:/);
  const zhMatch = html.match(/zh:\s*\{[\s\S]*?LEVExplain:\s*([\s\S]*?),\n\s*ThingsYouNeedToKnow:/);
  assert.ok(enMatch && zhMatch, "expected EN and ZH LEVExplain definitions");
  for (const raw of [enMatch[1], zhMatch[1]]) {
    assert.match(raw, /Likely Exploited Vulnerabilities/);
    assert.match(raw, /EPSS_ARCHIVE_DIR/);
  }
});
