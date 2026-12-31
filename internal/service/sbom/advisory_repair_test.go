// SPDX-License-Identifier: MIT

//go:build unit

package ssbom

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdvisoryRepair(t *testing.T) {
	listing := func(versions ...string) Vuln { return Vuln{ID: "CVE-2099-0001", FixVersions: versions} }
	ranged := func(fixed string) Vuln {
		return Vuln{ID: "CVE-2099-0002", FixVersions: []string{fixed}, RepairEvidence: &RepairEvidence{Ecosystem: "npm", Package: "p", Installed: "1.0.0",
			Ranges: []RepairInterval{{Start: "0", Fixed: fixed}}}}
	}
	for _, c := range []struct {
		name      string
		installed string
		ecosystem string
		findings  []Vuln
		version   string
		fixes     []bool
	}{
		{name: "no finding"},
		{name: "nothing listed", installed: "1.0.0", findings: []Vuln{listing()}},
		{name: "lowest version that fixes everything", installed: "1.0.0", findings: []Vuln{listing("1.2.0"), listing("1.10.0"), listing("1.9.0")}, version: "1.10.0", fixes: []bool{true, true, true}},
		{name: "older fixes are ignored", installed: "2.0.0", findings: []Vuln{listing("1.9.0", "2.1.0")}, version: "2.1.0", fixes: []bool{true}},
		{name: "only older fixes", installed: "3.0.0", findings: []Vuln{listing("1.9.0", "2.1.0")}},
		{name: "a fix for another major version does not carry over", installed: "1.0.0", findings: []Vuln{listing("1.2.0", "3.0.1"), listing("2.0.0")}, version: "3.0.1", fixes: []bool{true, true}},
		{name: "partial fix prefers the lower version", installed: "1.0.0", findings: []Vuln{listing("1.2.0"), listing()}, version: "1.2.0", fixes: []bool{true, false}},
		{name: "ranges decide when present", installed: "1.0.0", findings: []Vuln{ranged("1.5.0"), ranged("1.3.0")}, version: "1.5.0", fixes: []bool{true, true}},
		{name: "release branches of one major version stay apart", installed: "4.1.0", ecosystem: "PyPI", findings: []Vuln{listing("4.1.13", "4.2.7"), listing("4.2.1")}, version: "4.2.7", fixes: []bool{true, true}},
		{name: "a range can clear a finding without a listed fix", installed: "1.2.0", findings: []Vuln{ranged("1.5.0"), {ID: "CVE-2099-0003", RepairEvidence: &RepairEvidence{Ranges: []RepairInterval{{Start: "0", Last: "1.4.0"}}}}}, version: "1.5.0", fixes: []bool{true, true}},
		{name: "unknown installed version", findings: []Vuln{listing("1.2.0")}, version: "1.2.0", fixes: []bool{true}},
		{name: "debian revisions", installed: "1.0-1", ecosystem: "Debian", findings: []Vuln{listing("1.0-1+deb12u10"), listing("1.0-1+deb12u9")}, version: "1.0-1+deb12u10", fixes: []bool{true, true}},
	} {
		t.Run(c.name, func(t *testing.T) {
			component := Component{Name: "p", Version: c.installed, Vulns: c.findings}
			if c.ecosystem != "" {
				component.InstalledVersion = &InstalledVersionEvidence{Ecosystem: c.ecosystem, Package: "p", Version: c.installed, Confirmed: true}
			}
			got := component.AdvisoryRepair()
			require.Equal(t, c.version, got.Version)
			require.Equal(t, c.fixes, got.Fixes)
		})
	}
}

func TestListedFixesAreSortedAndNewer(t *testing.T) {
	component := Component{Version: "1.5.0"}
	require.Equal(t, []string{"1.9.0", "1.10.0", "2.0.0"}, component.ListedFixes(Vuln{FixVersions: []string{"2.0.0", "1.10.0", "", "1.5.0", "1.9.0", "1.4.9", "2.0.0"}}))
}

func TestListedFixesWithUncertainVersions(t *testing.T) {
	conflicting := Component{Version: "3.0.0", InstalledVersion: &InstalledVersionEvidence{Ecosystem: "npm", Package: "p", Version: "2.0.0"}}
	require.Equal(t, []string{"2.1.0"}, conflicting.ListedFixes(Vuln{FixVersions: []string{"2.1.0"}}))
	require.Equal(t, []string{"2.36-9+deb12u10"}, Component{Version: "2.36-9+deb12u9"}.ListedFixes(Vuln{FixVersions: []string{"2.36-9+deb12u10"}}))
	require.Equal(t, []string{"2.0"}, Component{Version: "2.0rc1"}.ListedFixes(Vuln{FixVersions: []string{"2.0", "1.9"}}))
}

func TestFindingOrderPutsTheDriverFirst(t *testing.T) {
	finding := func(id, score string, kev KEVStatus) Vuln {
		return Vuln{ID: id, CVEIDs: []string{id}, CVSSScore: score, KEV: kev, KEVCVE: id, EPSS: "0.01"}
	}
	bom := FormattedSBOM{ComponentInfo: map[string]Component{"p": {Name: "p", Version: "1.0.0", Vulns: []Vuln{
		finding("CVE-2099-0001", "5.0", KEVUnlisted), finding("CVE-2099-0002", "9.8", KEVUnlisted), finding("CVE-2099-0003", "4.0", KEVListed),
	}}}}
	threshold := RemediationThreshold
	assessments := bom.RemediationAssessments(&threshold)
	require.Len(t, assessments, 1)
	require.Equal(t, []int{2, 1, 0}, assessments[0].FindingOrder)
}

func TestConflictingInstalledVersion(t *testing.T) {
	for _, c := range []struct {
		version     string
		confirmed   bool
		conflicting bool
	}{{"1.0.0", true, false}, {"1.0.0", false, true}, {"1.0", false, false}, {"latest", false, false}} {
		evidence := InstalledVersionEvidence{Ecosystem: "npm", Package: "p", Version: c.version, Confirmed: c.confirmed}
		require.Equal(t, c.conflicting, evidence.Conflicting(), c.version)
	}
}
