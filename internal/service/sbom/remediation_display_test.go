// SPDX-License-Identifier: MIT

//go:build unit

package ssbom

import (
	"encoding/json"
	"testing"

	"ex-sbom/client/first"
	"ex-sbom/internal/domain"
	"github.com/stretchr/testify/require"
)

func TestRemediationDisplayFromStoredFindings(t *testing.T) {
	const id = "CVE-2024-99999"
	high := Vuln{ID: "GHSA-high", CVSSScore: "8.7", KEV: KEVUnlisted, RepairEvidence: &RepairEvidence{
		AdvisoryID: "GHSA-high", Ecosystem: "npm", Package: "pkg", Installed: "1.0.0",
		Ranges: []RepairInterval{{Start: "0", Fixed: "1.1.0"}},
	}}
	listed := Vuln{ID: id, CVEIDs: []string{id}, CVSSScore: "6.5", KEV: KEVListed, KEVCVE: id,
		EPSS: "0.20", EPSSPartial: true, LEV: "0.10", LEVMethod: first.RecentLEVMethod, LEVPartial: true,
		RepairEvidence: &RepairEvidence{AdvisoryID: id, Ecosystem: "npm", Package: "pkg", Installed: "1.0.0",
			Ranges: []RepairInterval{{Start: "0", Fixed: "2.0.0"}}},
	}
	bom := FormattedSBOM{ComponentInfo: map[string]Component{
		"confirmed":   {Name: "pkg", Version: "1.0.0", InstalledVersion: confirmedVersion("npm", "pkg", "1.0.0"), Vulns: []Vuln{high, listed}},
		"unconfirmed": {Name: "pkg", Version: "1.0.0", Vulns: []Vuln{listed}},
		"unknown":     {Vulns: []Vuln{{ID: "unknown", SuggestFixVersion: "9.9.9"}}},
		"unlisted":    {Vulns: []Vuln{{ID: "unlisted", CVSSScore: "0", EPSS: "0", KEV: KEVUnlisted}}},
		"clean":       {},
	}}
	rows := bom.RemediationByComponent()
	require.Len(t, rows, 4)
	r := rows["confirmed"]
	require.Equal(t, "urgent", r.Priority)
	require.Equal(t, id, r.DriverID)
	require.Equal(t, "1.1.0", r.Upgrade)
	require.Equal(t, "1.0.0", r.InstalledVersion)
	require.True(t, r.InstalledConfirmed)
	require.Equal(t, 1, r.Covered)
	require.Equal(t, 2, r.Total)
	require.Equal(t, "listed", r.KEVStatus)
	require.Equal(t, "listed", r.DriverKEVStatus)
	require.Equal(t, []string{id}, r.KEVIDs)
	require.Equal(t, []string{id}, r.ResidualKEV)
	require.Equal(t, []string{id}, r.DriverKEVIDs)
	require.Equal(t, 6.5, *r.CVSS)
	require.Equal(t, .20, *r.EPSS)
	require.Equal(t, .10, *r.LEV)
	require.True(t, r.EPSSPartial)
	require.True(t, r.LEVPartial)
	require.True(t, r.LikelihoodComplete) // A KEV hit reaches the maximum even with partial inputs.
	require.Equal(t, 1.0, *r.Likelihood)

	r = rows["unconfirmed"]
	require.Equal(t, "elevated", r.Priority)
	require.Empty(t, r.Upgrade)
	require.Empty(t, r.InstalledVersion)
	require.False(t, r.InstalledConfirmed)
	require.Equal(t, []string{id}, r.KEVIDs)

	r = rows["unknown"]
	require.Equal(t, "unknown", r.KEVStatus)
	require.Equal(t, "unknown", r.DriverKEVStatus)
	require.Equal(t, "review", r.Priority)
	require.Empty(t, r.Upgrade)
	wire, err := json.Marshal(r)
	require.NoError(t, err)
	require.NotContains(t, string(wire), `"cvss"`)
	require.NotContains(t, string(wire), `"likelihood"`)
	require.Contains(t, string(wire), `"kev_ids":[]`)

	r = rows["unlisted"]
	require.Equal(t, "unlisted", r.KEVStatus)
	require.Equal(t, 0.0, *r.CVSS)
	require.Equal(t, 0.0, *r.Likelihood)
	require.False(t, r.LikelihoodComplete)
	bom.ReportSource = &ReportSource{LEVArchiveStatus: LEVArchiveDisabled}
	r = bom.RemediationByComponent()["unlisted"]
	require.True(t, r.LEVDisabled)
	require.True(t, r.LikelihoodComplete)
	require.Equal(t, "routine", r.Priority)
}

func TestRemediationDisplayFollowsVersionSnapshot(t *testing.T) {
	cache := NewInMemoryCache()
	svc := NewService(nil, cache)
	old := FormattedSBOM{ComponentInfo: map[string]Component{"key": {Vulns: []Vuln{{ID: "old"}}}}}
	next := FormattedSBOM{ComponentInfo: map[string]Component{"key": {Vulns: []Vuln{{ID: "new"}}}}}
	check := func(version string, expected FormattedSBOM) {
		t.Helper()
		got, row, err := svc.GetForComponent(1, version, "key")
		require.NoError(t, err)
		require.Equal(t, expected, got)
		require.Equal(t, expected.RemediationByComponent()["key"], *row)
	}
	cache.Set(1, "release", old)
	check("release", old)
	cache.Rename(1, "release", "renamed")
	check("renamed", old)
	cache.Set(1, "renamed", next)
	check("renamed", next)
	cache.ReplaceProject(1, map[domain.Version]FormattedSBOM{"renamed": old})
	check("renamed", old)
	cache.ReplaceLoadedProject(1, map[domain.Version]FormattedSBOM{"renamed": next}, nil)
	check("renamed", next)
	cache.Delete(1, "renamed")
	_, _, err := svc.GetForComponent(1, "renamed", "key")
	require.Error(t, err)
}
