// SPDX-License-Identifier: MIT

import { esc } from "./dom.js";

    // ═══════════════════════════════════════════════════════════════════════════
    // UTILITIES — pure helpers with no side effects
    // ═══════════════════════════════════════════════════════════════════════════
    // JS port of Go's GetVulnDepPaths — BFS from start to each end node.
    export function _getVulnDepPaths(start, ends, depMap) {
      const paths = [];
      for (const end of ends) {
        if (start === end) continue;
        const visited = new Set();
        const path = [];
        function find(cur) {
          if (visited.has(cur)) return false;
          visited.add(cur);
          if (cur === end) { path.push(cur); return true; }
          for (const next of (depMap[cur] || [])) {
            if (find(next)) { path.unshift(cur); return true; }
          }
          return false;
        }
        if (find(start)) paths.push({ start, end, path });
      }
      return paths;
    }
    export function _severityFromCvss(score) {
      if (!score) return "Unknown";
      const n = parseFloat(score);
      if (isNaN(n))  return "Unknown";
      if (n >= 9.0)  return "Critical";
      if (n >= 7.0)  return "High";
      if (n >= 4.0)  return "Medium";
      if (n >= 0.1)  return "Low";
      return "None";
    }

    // Severity marker: a shape (drawn in CSS) plus the translated label,
    // so the level never depends on colour alone.
    export function _severityClass(severity) {
      switch (severity.toLowerCase()) {
        case "critical": return "severity-marker severity-critical";
        case "high":     return "severity-marker severity-high";
        case "medium":   return "severity-marker severity-medium";
        case "low":      return "severity-marker severity-low";
        case "none":     return "severity-marker severity-none";
        default:         return "severity-marker severity-unknown";
      }
    }

    // Percentages for EPSS / LEV, which arrive as probabilities 0–1 (numbers or
    // numeric strings). Two decimals; 0 is a value ("0.00%"); a value above 0
    // that rounds to 0.00 reads "< 0.01%". A lower bound is rounded down so that
    // "at least x" never overstates it. Missing, non-numeric or out-of-range
    // input returns null: the caller shows its own wording for "no data".
    export function formatPercent(value, { lowerBound = false } = {}) {
      const n = _probability(value);
      if (n == null) return null;
      // Work in hundredths of a percent, cleaned of binary noise (0.0035 * 1e4).
      const hundredths = Number((n * 10000).toFixed(6));
      if (lowerBound) return (Math.floor(hundredths) / 100).toFixed(2) + "%";
      const rounded = Math.round(hundredths);
      if (rounded === 0 && n > 0) return "< 0.01%";
      return (rounded / 100).toFixed(2) + "%";
    }

    function _probability(value) {
      if (typeof value === "string") value = value.trim();
      if (value === "" || value == null || typeof value === "boolean") return null;
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0 || n > 1) return null;
      return n;
    }

    // CVSS base score with one decimal ("0.0" is a value); null when missing,
    // non-numeric or outside 0–10.
    export function formatCvss(value) {
      if (typeof value === "string") value = value.trim();
      if (value === "" || value == null || typeof value === "boolean") return null;
      const n = Number(value);
      if (!Number.isFinite(n) || n < 0 || n > 10) return null;
      return n.toFixed(1);
    }

    // Advisory details are external Markdown. Every piece of source text goes
    // through esc() before any markup is added; only the markup generated here
    // is HTML. Supported: headings (all at body size), paragraphs, bullet and
    // numbered lists (one level), fenced code (language tag dropped, lines kept
    // as written), quotes, tables (shown as their source in a scrolling block),
    // inline code, bold, italics and http(s) links (other links keep their text);
    // the <details>/<summary> wrapper of GitHub advisories (see below).
    export function _renderMarkdown(md) {
      if (!md) return "";
      const lines = String(md).replace(/\r\n?/g, "\n").replace(/\u0000/g, "").split("\n");
      const out = [];
      let para = [];
      let list = null;
      let quote = [];
      let table = [];
      const flush = () => {
        if (para.length) out.push(`<p>${_inlineMarkdown(para.join("\n"))}</p>`);
        if (list) {
          const start = list.tag === "ol" && list.start !== 1 ? ` start="${list.start}"` : "";
          out.push(`<${list.tag} class="md-list"${start}>${list.items.map(item => `<li class="md-li">${_inlineMarkdown(item)}</li>`).join("")}</${list.tag}>`);
        }
        if (quote.length) out.push(`<blockquote class="md-quote"><p>${_inlineMarkdown(quote.join("\n"))}</p></blockquote>`);
        if (table.length) out.push(`<pre class="md-pre"><code>${esc(table.join("\n"))}</code></pre>`);
        para = []; list = null; quote = []; table = [];
      };
      for (let i = 0; i < lines.length; i++) {
        const line = lines[i];
        const fence = /^ {0,3}(`{3,}|~{3,})/.exec(line);
        if (fence) {
          flush();
          const code = [];
          for (i++; i < lines.length && !lines[i].trimStart().startsWith(fence[1]); i++) code.push(lines[i]);
          out.push(`<pre class="md-pre"><code>${esc(code.join("\n"))}</code></pre>`);
          continue;
        }
        if (!line.trim()) { flush(); continue; }
        // Advisories written for GitHub wrap a part in <details> with a
        // <summary> title. No HTML is interpreted here: these two tags, on
        // lines of their own, are recognised as text and not shown, and the
        // title becomes a heading. Anywhere else they stay visible as text.
        if (/^\s*<details(?:\s[^<>]*)?>\s*$/i.test(line) || /^\s*<\/details>\s*$/i.test(line)) { flush(); continue; }
        const summary = /^\s*(?:<details(?:\s[^<>]*)?>\s*)?<summary>(.*?)<\/summary>\s*$/i.exec(line);
        if (summary) {
          flush();
          const title = summary[1].replace(/<\/?(?:b|strong|i|em)>/gi, "").trim();
          if (title) out.push(`<h5 class="md-heading">${_inlineMarkdown(title)}</h5>`);
          continue;
        }
        const heading = /^ {0,3}(#{1,6})\s+(.*?)(?:\s+#+)?\s*$/.exec(line);
        if (heading) {
          flush();
          out.push(`<h5 class="md-heading">${_inlineMarkdown(heading[2])}</h5>`);
          continue;
        }
        if (/^ {0,3}([-*_])(?:\s*\1){2,}\s*$/.test(line)) { flush(); continue; }
        if (/^\s*\|/.test(line)) {
          if (!table.length) flush();
          table.push(line);
          continue;
        }
        const quoted = /^ {0,3}>\s?(.*)$/.exec(line);
        if (quoted) {
          if (!quote.length) flush();
          quote.push(quoted[1]);
          continue;
        }
        const bullet = /^\s*[-*+]\s+(.*)$/.exec(line);
        const numbered = bullet ? null : /^\s*(\d{1,9})[.)]\s+(.*)$/.exec(line);
        if (bullet || numbered) {
          const tag = bullet ? "ul" : "ol";
          if (!list || list.tag !== tag) {
            flush();
            list = { tag, start: numbered ? Number(numbered[1]) : 1, items: [] };
          }
          list.items.push(bullet ? bullet[1] : numbered[2]);
          continue;
        }
        if (list && /^\s/.test(line)) {
          list.items[list.items.length - 1] += "\n" + line.trim();
          continue;
        }
        if (list || quote.length || table.length) flush();
        para.push(line);
      }
      flush();
      return out.join("");
    }

    // Inline Markdown on one block of source text: escaped first, then code
    // spans and links are set aside so that emphasis cannot reach into them.
    function _inlineMarkdown(text) {
      const held = [];
      const hold = html => `\u0000${held.push(html) - 1}\u0000`;
      const restore = s => s.replace(/\u0000(\d+)\u0000/g, (m, n) => restore(held[Number(n)]));
      const emphasis = s => s
        .replace(/\*\*(?=\S)([^\n]*?\S)\*\*/g, "<strong>$1</strong>")
        .replace(/__(?=\S)([^\n]*?\S)__/g, "<strong>$1</strong>")
        .replace(/\*(?=[^\s*])([^*\n]*?[^\s*]|[^\s*])\*/g, "<em>$1</em>")
        .replace(/(^|[\s(])_(?=[^\s_])([^_\n]*?[^\s_]|[^\s_])_(?=$|[\s).,;:!?])/g, "$1<em>$2</em>");
      let s = esc(text)
        .replace(/`([^`\n]+)`/g, (m, code) => hold(`<code class="md-code">${code}</code>`));
      s = s.replace(/\[([^\]\n]*)\]\(([^()\s]*(?:\([^()\s]*\)[^()\s]*)*)(?:\s+&quot;[^\n]*?&quot;)?\)/g, (m, label, href) =>
        hold(/^https?:\/\/\S+$/i.test(href)
          ? `<a href="${href}" target="_blank" rel="noopener noreferrer" class="md-link">${emphasis(label)}</a>`
          : emphasis(label)));
      return restore(emphasis(s));
    }
