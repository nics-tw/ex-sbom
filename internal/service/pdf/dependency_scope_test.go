// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"testing"

	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestDependencyScopeRequiresComponentEdge(t *testing.T) {
	bom := ssbom.FormattedSBOM{Components: []string{"a", "b"}, ComponentToLevel: map[string]int{"a": 0, "b": 1}}
	for _, edges := range []map[string][]string{nil, {"a": {}}, {"a": {"a"}}, {"root": {"b"}}, {"a": {"missing"}}, {"a": {"ref"}, "ref": {"a", "ref"}}} {
		bom.Dependency = edges
		require.False(t, hasComponentEdge(bom))
		for _, item := range newModel(bom).listings {
			require.Empty(t, item.scope)
		}
	}
	for _, edges := range []map[string][]string{
		{"a": {"b"}},
		{"a": {"ref"}, "ref": {"ref", "project"}, "project": {"ref", "b"}},
	} {
		bom.Dependency = edges
		listings := newModel(bom).listings
		require.Equal(t, "direct", listings[0].scope)
		require.Equal(t, "transitive", listings[1].scope)
	}
}
