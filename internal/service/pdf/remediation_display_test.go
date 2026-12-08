//go:build unit

// SPDX-License-Identifier: MIT
package pdf

import (
	"testing"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
	"github.com/stretchr/testify/require"
)

func TestPDFRemediationGroupsKeepEvidenceAndCumulativeCounts(t *testing.T) {
	const id = "CVE-2021-23337"
	v := ssbom.Vuln{ID: id, CVEIDs: []string{id}, KEV: ssbom.KEVUnlisted, CVSSScore: "7.2", EPSS: "0.206",
		RepairEvidence: &ssbom.RepairEvidence{AdvisoryID: id, Ecosystem: "npm", Package: "lodash", Installed: "4.17.20", Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: "4.18.0"}}}}
	c := ssbom.Component{Name: "lodash", Version: "4.17.20", InstalledVersion: pdfConfirmedVersion("lodash", "4.17.20"), Vulns: []ssbom.Vuln{v}}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{"Package-npm-1": c, "Package-npm-2": c}}
	threshold := ssbom.RemediationThreshold
	raw := bom.RemediationAssessments(&threshold)
	for _, lang := range []string{English, TraditionalChinese} {
		d := document{language: lang}
		groups := d.remediationGroups(raw, bom, nil)
		require.Len(t, groups, 1)
		require.Len(t, groups[0].keys, 2)
		require.Contains(t, groups[0].title, d.label("2 instances", "共 2 個元件"))
		require.NotContains(t, groups[0].title, "Package-npm-")
		require.Equal(t, 2, groups[0].CumulativeCovered)
		require.Equal(t, 1, groups[0].CumulativeFullyCoveredCVEs)
		cells := d.remediationRows(groups, bom, nil)[0].Cells
		require.Equal(t, "4.18.0", cells[2])
		require.Equal(t, d.label("All 2 findings", "全部 2 筆"), cells[3])
	}
	// With identical IDs but different observations neither instance may hide the other.
	different := c
	different.Vulns = []ssbom.Vuln{v}
	different.Vulns[0].EPSS = "0.8"
	bom.ComponentInfo["Package-npm-2"] = different
	d := document{language: English}
	raw = bom.RemediationAssessments(&threshold)
	groups := d.remediationGroups(raw, bom, nil)
	require.Len(t, groups, 2)
	require.Contains(t, groups[0].title, "instance 1")
	require.Contains(t, groups[1].title, "instance 2")
	bom.ComponentInfo["Package-npm-2"] = c
	require.Len(t, d.remediationGroups(raw, bom, map[string]int{"Package-npm-1": 0, "Package-npm-2": 1}), 2)
	other := c
	other.Name = "other"
	bom.ComponentInfo["other"] = other
	middle := raw[0]
	middle.Key = "other"
	middle.Name = "other"
	require.Len(t, d.remediationGroups([]ssbom.ComponentAssessment{raw[0], middle, raw[1]}, bom, nil), 3)
}

func TestRankingFactorsAndDetailedSignalKeepTheirSources(t *testing.T) {
	const id = "CVE-2021-23337"
	v := ssbom.Vuln{ID: id, CVEIDs: []string{id}, CVSSScore: "7.2", CVSSVersion: "3.1", EPSS: "0.206", EPSSCVE: id, LEV: "0.0137", LEVCVE: id, LEVMethod: first.RecentLEVMethod, LEVPartial: true, KEV: ssbom.KEVUnlisted}
	driver := ssbom.FindingAssessment{Finding: v, HasCVSS: true, Signal: v.ExploitationSignal(v.KEV, nil)}
	d := document{language: TraditionalChinese}
	require.Equal(t, "EPSS：20.6%\nCVSS：7.2（高）\nLEV：至少 1.37%", d.rankingFactors(driver, nil))
	require.Equal(t, "綜合利用指標 至少 20.6%（取自 EPSS） · KEV 未列入", d.rankingSignal(v, driver.Signal, nil))
}

func TestRankingRowsKeepVersionActionAtEveryPriority(t *testing.T) {
	const key = "library"
	component := ssbom.Component{Name: key, Version: "1.2.0", InstalledVersion: pdfConfirmedVersion(key, "1.2.0")}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{key: component}}
	for _, lang := range []string{English, TraditionalChinese} {
		d := document{language: lang}
		for priority := ssbom.RemediationUrgent; priority >= ssbom.RemediationRoutine; priority-- {
			entry := remediationGroup{ComponentAssessment: ssbom.ComponentAssessment{Key: key, Upgrade: "1.2.1",
				Driver: ssbom.FindingAssessment{Priority: priority}}}
			row := d.remediationRows([]remediationGroup{entry}, bom, nil)[0].Cells
			if priority == ssbom.RemediationReview {
				require.Equal(t, "1", row[0])
			} else {
				require.Contains(t, row[0], d.remediationPriorityLabel(priority))
			}
			require.Contains(t, row[4], d.label("EPSS: Unavailable", "EPSS：未取得"))
			require.Equal(t, "1.2.1", row[2])
		}
		withoutTarget := remediationGroup{ComponentAssessment: ssbom.ComponentAssessment{Key: key}}
		require.Contains(t, d.fixAction(withoutTarget, component), d.label("from the supplier", "向供應者確認"))
		require.Contains(t, d.fixAction(withoutTarget, ssbom.Component{}), d.label("Confirm the installed version", "確認已安裝版本"))
	}
}

func TestRemediationRowsShowActionsForTheEvidence(t *testing.T) {
	const key = "library"
	component := ssbom.Component{Name: key, Version: "1.2.0", InstalledVersion: pdfConfirmedVersion(key, "1.2.0"), Vulns: []ssbom.Vuln{{}, {}}}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{key: component}}
	for _, lang := range []string{English, TraditionalChinese} {
		d := document{language: lang}
		entry := remediationGroup{title: key + " 1.2.0", ComponentAssessment: ssbom.ComponentAssessment{
			Key: key, Name: key, Version: "1.2.0", Upgrade: "1.2.1", Covered: 1,
			Driver:             ssbom.FindingAssessment{Priority: ssbom.RemediationUrgent},
			ResidualUrgentCVEs: []string{"CVE-2024-1234"},
		}}
		row := d.remediationRows([]remediationGroup{entry}, bom, map[string]int{key: 1})[0]
		require.Equal(t, "library\n1.2.0", row.Cells[1])
		require.Equal(t, "1.2.1", row.Cells[2])
		require.Contains(t, row.Cells[3], d.label("Expected fixes: 1\nFollow-up findings: 1", "預計修補 1 筆\n另有 1 筆需追蹤"))
		require.Contains(t, row.Cells[3], d.label("Confirm deployment and exposure.", "確認實際部署與曝險。"))
		require.Contains(t, row.Cells[3], d.label("Confirm the parent dependency", "確認上游相依元件"))
		require.Contains(t, row.Cells[3], d.label("remaining KEV findings", "尚未確認涵蓋的 KEV 弱點"))
		require.True(t, row.HasUpgrade)
		require.True(t, row.HasFollowUp)
	}
}
