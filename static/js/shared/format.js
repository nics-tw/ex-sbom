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

    export function _renderMarkdown(md) {
      if (!md) return "";
      // escape first: vulnerability details are external input, only the
      // markup generated below is allowed to remain as HTML
      return esc(md)
        .replace(/^### (.*$)/gm, '<h3 class="md-heading">$1</h3>')
        .replace(/^## (.*$)/gm,  '<h2 class="md-heading">$1</h2>')
        .replace(/^# (.*$)/gm,   '<h1 class="md-heading">$1</h1>')
        .replace(/\*\*(.*?)\*\*/g, "<strong>$1</strong>")
        .replace(/\*(.*?)\*/g,     "<em>$1</em>")
        .replace(/```([\s\S]*?)```/g, '<pre class="md-pre"><code>$1</code></pre>')
        .replace(/`(.*?)`/g, '<code class="md-code">$1</code>')
        .replace(/\[(.*?)\]\((.*?)\)/g, (m, text, href) =>
          /^https?:\/\//i.test(href)
            ? `<a href="${href}" target="_blank" rel="noopener noreferrer" class="md-link">${text}</a>`
            : text)
        .replace(/^\s*-\s(.*$)/gm, '<li class="md-li">$1</li>')
        .replace(/^\s*(\n)?([^\n]+)/gm, m => /^<(\/)?(h1|h2|h3|pre|li)/i.test(m) ? m : `<p class="md-p">${m}</p>`)
        .replace(/<p><\/p>/g, "");
    }
