// SPDX-License-Identifier: MIT
//go:build unit

package pdf

import (
	ssbom "ex-sbom/internal/service/sbom"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPDFDependencyScopeRequiresComponentEdge(t *testing.T) {
	bom := ssbom.FormattedSBOM{Components: []string{"a", "b"}, ComponentToLevel: map[string]int{"a": 0, "b": 1}}
	for _, edges := range []map[string][]string{nil, {"a": {}}, {"a": {"a"}}, {"root": {"b"}}, {"a": {"missing"}}, {"a": {"ref"}, "ref": {"a", "ref"}}} {
		bom.Dependency = edges
		entries := sortedComponents(bom)
		require.Equal(t, "unknown", entries[0].scope)
		require.Equal(t, "unknown", entries[1].scope)
	}
	for _, edges := range []map[string][]string{
		{"a": {"b"}},
		{"a": {"ref"}, "ref": {"ref", "project"}, "project": {"ref", "b"}},
	} {
		bom.Dependency = edges
		entries := sortedComponents(bom)
		require.Equal(t, "direct", entries[0].scope)
		require.Equal(t, "transitive", entries[1].scope)
		require.Equal(t, 1, pdfLevels(bom)["b"])
	}
}
