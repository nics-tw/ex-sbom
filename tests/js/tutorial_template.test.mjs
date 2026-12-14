import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(import.meta.dirname, "../..");

// The tutorial is a view of the main page; its texts live in static/js/shared/i18n.js.
// templates/tutorial.html only takes the old address to that view.
test("tutorial.html leads to the tutorial view without inline script", () => {
  const html = fs.readFileSync(path.join(root, "templates/tutorial.html"), "utf8");
  assert.match(html, /<meta http-equiv="refresh" content="0; url=\/#tutorial"/);
  assert.match(html, /<a href="\/#tutorial"/);
  assert.equal([...html.matchAll(/<script\b/gi)].length, 0, "the redirect page needs no script");
});

test("the tutorial's LEV text keeps the NIST name and the archive note in both languages", () => {
  const source = fs.readFileSync(path.join(root, "static/js/shared/i18n.js"), "utf8");
  const texts = [...source.matchAll(/^\s*tutorialLev:\s*("(?:[^"\\]|\\.)*"),$/gm)].map(match => JSON.parse(match[1]));
  assert.equal(texts.length, 2, "expected the English and the Chinese tutorialLev");
  for (const text of texts) {
    assert.match(text, /Likely Exploited Vulnerabilities/);
    assert.match(text, /NIST CSWP 41/);
    assert.match(text, /EPSS_ARCHIVE_DIR/);
  }
});
