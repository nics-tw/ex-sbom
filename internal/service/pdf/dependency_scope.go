// SPDX-License-Identifier: MIT

package pdf

import ssbom "ex-sbom/internal/service/sbom"

func hasComponentEdge(bom ssbom.FormattedSBOM) bool {
	if len(bom.Dependency) == 0 {
		return false
	}
	names := make(map[string]bool, len(bom.Components)+len(bom.ComponentInfo))
	for _, name := range bom.Components {
		names[name] = true
	}
	for name := range bom.ComponentInfo {
		names[name] = true
	}
	// Track up to two distinct inventory origins per intermediary. Two
	// origins are enough to distinguish a real path from a cycle to itself.
	origins := make(map[string][]string)
	type step struct{ node, origin string }
	var pending []step
	for name := range names {
		if name != "" {
			pending = append(pending, step{name, name})
		}
	}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, child := range bom.Dependency[current.node] {
			if child == "" {
				continue
			}
			if names[child] {
				if child != current.origin {
					return true
				}
				continue
			}
			seen := origins[child]
			if len(seen) == 2 || len(seen) == 1 && seen[0] == current.origin {
				continue
			}
			origins[child] = append(seen, current.origin)
			pending = append(pending, step{child, current.origin})
		}
	}
	return false
}

func pdfLevels(bom ssbom.FormattedSBOM) map[string]int {
	if hasComponentEdge(bom) {
		return bom.ComponentToLevel
	}
	return nil
}
