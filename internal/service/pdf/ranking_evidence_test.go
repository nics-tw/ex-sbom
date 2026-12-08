//go:build unit

// SPDX-License-Identifier: MIT

package pdf

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
	"github.com/stretchr/testify/require"
)

func TestRankingSignalUsesStoredEvidence(t *testing.T) {
	const cve = "CVE-2025-0001"
	catalog := ssbom.Vuln{ID: "GHSA-example", CVEIDs: []string{cve, "CVE-2025-0002"}, KEV: ssbom.KEVListed, KEVCVEs: []string{cve}}
	complete := ssbom.Vuln{ID: cve, CVEIDs: []string{cve}, KEV: ssbom.KEVUnlisted, EPSS: "0.12", LEV: "0.38", LEVMethod: first.LEVMethod}
	unknown := complete
	unknown.KEV = ssbom.KEVUnknown
	tied := complete
	tied.EPSS = tied.LEV
	zero := complete
	zero.EPSS, zero.LEV = "0", "0"
	disabled := complete
	disabled.LEV = ""
	for _, tc := range []struct {
		name           string
		v              ssbom.Vuln
		source         *ssbom.ReportSource
		en, zh, absent string
	}{
		{"confirmed exploit", catalog, nil, "Known exploitation (CISA KEV) · " + cve, "已知遭利用（CISA KEV） · " + cve, "CVE-2025-0002"},
		{"checked unlisted", complete, nil, "38% (from LEV) · Not listed in KEV", "38%（取自 LEV） · KEV 未列入", "100%"},
		{"catalog unavailable", unknown, nil, "At least 38% (from LEV) · No complete data: KEV", "至少 38%（取自 LEV） · 資料不足：KEV", "100%"},
		{"tie", tied, nil, "38% (from EPSS, LEV)", "38%（取自 EPSS, LEV）", "KEV, EPSS"},
		{"zero", zero, nil, "0% · Not listed in KEV", "0% · KEV 未列入", "100%"},
		{"disabled", disabled, &ssbom.ReportSource{LEVArchiveStatus: ssbom.LEVArchiveDisabled}, "Enabled-source maximum: 12% (from EPSS) (LEV disabled)", "已啟用來源最大值：12%（取自 EPSS）（LEV 停用）", "100%"},
		{"no aliases", ssbom.Vuln{ID: "OSV-id"}, nil, "KEV unknown (no CVE to check)", "KEV 未知（無 CVE 可比對）", "0%"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kev, _ := tc.v.KEVEvidence()
			for _, lang := range []string{TraditionalChinese, English} {
				doc := document{language: lang}
				got := doc.rankingSignal(tc.v, tc.v.ExploitationSignal(kev, tc.source), tc.source)
				require.Contains(t, got, doc.label(tc.en, tc.zh))
				require.NotContains(t, got, tc.absent)
			}
		})
	}
}

func TestRankingRowSeparatesComponentAndDriverCVSS(t *testing.T) {
	const cve = "CVE-2025-0001"
	findings := []ssbom.Vuln{
		{ID: "GHSA-severe", CVSSScore: "9.8"},
		{ID: "GHSA-driver", CVSSScore: "7.5", CVSSVersion: "3.1", CVEIDs: []string{cve}, KEV: ssbom.KEVListed, KEVCVEs: []string{cve}},
	}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{"a": {Name: "pkg", Version: "1", Vulns: findings}}}
	threshold := ssbom.RemediationThreshold
	for _, lang := range []string{TraditionalChinese, English} {
		doc := document{language: lang}
		rows := doc.remediationRows(doc.remediationGroups(bom.RemediationAssessments(&threshold), bom, nil), bom)
		require.Len(t, rows, 1)
		cells := rows[0].Cells
		require.Equal(t, "—", cells[2])
		require.Contains(t, cells[3], doc.label("Confirm the installed version", "確認已安裝版本"))
		require.Contains(t, cells[4], doc.label("CVSS: 7.5 (High)", "CVSS：7.5（高）"))
		require.Contains(t, cells[4], doc.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）"))
		require.NotContains(t, cells[4], "9.8")
	}
}

func TestRankingHomepageBoundsAliasesOfSingleFinding(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext required to verify PDF pagination")
	}
	ids := make([]string, 96)
	for i := range ids {
		ids[i] = fmt.Sprintf("CVE-2099-%04d", 1000+i)
	}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"pkg": {Name: "pkg", Version: "1.0.0", InstalledVersion: pdfConfirmedVersion("pkg", "1.0.0"),
			Vulns: []ssbom.Vuln{{ID: "GHSA-example", CVEIDs: ids, KEVCVEs: ids, KEV: ssbom.KEVListed}}},
	}}
	for _, lang := range []string{TraditionalChinese, English} {
		t.Run(lang, func(t *testing.T) {
			var pdf bytes.Buffer
			require.NoError(t, Generate(&pdf, Report{Language: lang, SBOM: bom}))
			cmd := exec.Command(extract, "-enc", "UTF-8", "-layout", "-", "-")
			cmd.Stdin = &pdf
			text, err := cmd.Output()
			require.NoError(t, err)
			first, details, found := strings.Cut(string(text), "\f")
			require.True(t, found)
			d := document{language: lang}
			require.Contains(t, first, d.label("Next action", "下一步"))
			require.Contains(t, first, d.label("If only action 1 is completed", "若本輪只完成第 1 項"))
			for _, id := range ids[:4] {
				require.Contains(t, first, id)
			}
			for _, id := range ids[4:] {
				require.NotContains(t, first, id)
			}
			for _, id := range ids {
				require.Contains(t, details, id)
			}
		})
	}
}

func TestRankingBasisIncludesInputsBelowKEVMaximum(t *testing.T) {
	const id = "CVE-2025-0001"
	v := ssbom.Vuln{ID: id, CVEIDs: []string{id}, KEV: ssbom.KEVListed, KEVCVEs: []string{id}, EPSS: "0.12", LEV: "0.38", LEVMethod: first.LEVMethod, LEVPartial: true}
	driver := ssbom.FindingAssessment{Finding: v, Signal: v.ExploitationSignal(ssbom.KEVListed, nil)}
	for _, lang := range []string{English, TraditionalChinese} {
		d := &document{language: lang}
		for _, homepage := range []bool{true, false} {
			basis := d.rankingBasis(driver, nil, homepage)
			require.Contains(t, basis, d.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）"))
			require.Contains(t, basis, "EPSS 12%")
			require.Contains(t, basis, d.label("LEV at least 38%", "LEV 至少 38%"))
		}
	}
}
