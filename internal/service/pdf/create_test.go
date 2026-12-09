// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"ex-sbom/internal/domain"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestQueryStatusWording(t *testing.T) {
	for _, tc := range []struct {
		status   ssbom.QueryStatus
		findings int
		zh, en   string
	}{
		{ssbom.QueryCompleted, 0, "查詢完成，未發現已知弱點", "Query completed. No known vulnerabilities found."},
		{ssbom.QueryCompleted, 1, "查詢完成，已列出弱點紀錄", "Query completed. Findings are listed below."},
		{ssbom.QueryPartial, 0, "查詢部分完成，涵蓋範圍或回傳的弱點紀錄尚未完整確認", "Query partially completed. Coverage or returned findings could not be fully confirmed."},
		{ssbom.QueryNotRun, 0, "未執行弱點查詢", "No vulnerability query was performed."},
		{ssbom.QueryFailed, 0, "弱點查詢失敗", "Vulnerability query failed."},
		{"", 0, "查詢狀態未記錄", "Query status was not recorded."},
	} {
		require.Equal(t, tc.zh, (&document{language: TraditionalChinese}).queryStatus(tc.status, tc.findings))
		require.Equal(t, tc.en, (&document{language: English}).queryStatus(tc.status, tc.findings))
	}
}

func TestRemediationHomepageWithoutFindings(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF homepage")
	}
	for _, lang := range []string{English, TraditionalChinese} {
		for _, status := range []ssbom.QueryStatus{
			ssbom.QueryCompleted, ssbom.QueryPartial, ssbom.QueryNotRun, ssbom.QueryFailed, "",
		} {
			t.Run(lang+"/"+string(status), func(t *testing.T) {
				var output bytes.Buffer
				require.NoError(t, generateUntagged(&output, Report{
					Language: lang,
					SBOM:     ssbom.FormattedSBOM{ReportSource: &ssbom.ReportSource{Status: status}},
				}))
				cmd := exec.Command(extract, "-enc", "UTF-8", "-eol", "unix", "-f", "1", "-l", "1", "-layout", "-", "-")
				cmd.Stdin = &output
				page, err := cmd.Output()
				require.NoError(t, err)
				text := string(page)
				doc := &document{language: lang}
				require.Contains(t, text, doc.label("Remediation summary", "修補摘要"))
				require.Contains(t, text, doc.queryStatus(status, 0))
				caution := doc.label("No remediation order", "目前無法判定修補順序")
				empty := doc.label("No remediation items for this query.", "本次無修補項目。")
				if status == ssbom.QueryCompleted {
					require.Contains(t, text, empty)
					require.Contains(t, text, "0 / 0")
					require.NotContains(t, text, caution)
				} else {
					require.NotContains(t, text, empty)
					summary, _, _ := strings.Cut(text, doc.label("Analysis summary", "分析摘要"))
					require.NotContains(t, summary, "0 / 0")
					require.Contains(t, text, caution)
					require.NotContains(t, text, doc.queryStatus(ssbom.QueryCompleted, 0))
				}
			})
		}
	}
}

func pdfConfirmedVersion(name, version string) *ssbom.InstalledVersionEvidence {
	return &ssbom.InstalledVersionEvidence{Ecosystem: "npm", Package: name, Version: version, Confirmed: true}
}

func TestRemediationHomepageLinksToAllUrgentFindings(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF homepage")
	}
	checked := time.Date(2026, 11, 23, 1, 2, 3, 0, time.UTC)
	bom := ssbom.FormattedSBOM{
		ReportSource:  &ssbom.ReportSource{Status: ssbom.QueryCompleted, KEVCheckedAt: &checked},
		ComponentInfo: map[string]ssbom.Component{},
	}
	for _, key := range []string{"a", "b", "c", "d"} {
		bom.ComponentInfo[key] = ssbom.Component{
			Name: key + "-" + strings.Repeat("long-component-name-", 20), Version: "1.0.0",
			InstalledVersion: pdfConfirmedVersion(key, "1.0.0"),
			Vulns: []ssbom.Vuln{{ID: "CVE-2025-0001", CVEIDs: []string{"CVE-2025-0001"},
				KEV: ssbom.KEVListed, KEVCVE: "CVE-2025-0001"}},
		}
	}
	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			var output bytes.Buffer
			require.NoError(t, generateUntagged(&output, Report{Language: lang, SBOM: bom}))
			require.Contains(t, output.String(), "/Subtype /Link")
			require.Contains(t, output.String(), "/Dest [")
			cmd := exec.Command(extract, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
			cmd.Stdin = &output
			raw, err := cmd.Output()
			require.NoError(t, err)
			pages := strings.Split(string(raw), "\f")
			doc := &document{language: lang}
			require.Regexp(t, doc.label(`Components to update immediately[ 	]+\|[ 	]+4`, `需立即更新的元件[ 	]+\|[ 	]+4`), pages[0])
			require.Contains(t, pages[0], doc.label("View remediation order", "查看修補順序表"))
			require.NotContains(t, pages[0], "1. ")
			require.NotContains(t, pages[0], "2. ")
			continuation := strings.Join(pages[1:], "\n")
			require.Regexp(t, `(?m)^1\.\s+[a-d]-long-component-`, continuation)
			require.Regexp(t, `(?m)^2\.\s+[a-d]-long-component-`, continuation)
			require.Regexp(t, `(?m)^4\.\s+[a-d]-long-component-`, continuation)
			require.Contains(t, continuation, "d-long-component-name-")
		})
	}
}

func TestGroupedUrgentHomepageCountsTasksAndInstances(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF homepage")
	}
	checked := time.Now()
	c := ssbom.Component{Name: "pkg", Version: "1", InstalledVersion: pdfConfirmedVersion("pkg", "1"), Vulns: []ssbom.Vuln{{ID: "CVE-2025-0001", CVEIDs: []string{"CVE-2025-0001"}, KEV: ssbom.KEVListed, KEVCVE: "CVE-2025-0001"}}}
	bom := ssbom.FormattedSBOM{ReportSource: &ssbom.ReportSource{Status: ssbom.QueryCompleted, KEVCheckedAt: &checked}, ComponentInfo: map[string]ssbom.Component{"first": c, "second": c}}
	var out bytes.Buffer
	require.NoError(t, Generate(&out, Report{Language: English, SBOM: bom}))
	cmd := exec.Command(extract, "-f", "1", "-l", "1", "-layout", "-", "-")
	cmd.Stdin = &out
	page, err := cmd.Output()
	require.NoError(t, err)
	require.Regexp(t, `Remediation tasks[^
]+Findings expected to be addressed[^
]+Findings to follow up\s+1\s+0\s*/\s*2\s+2`, string(page))
	require.Regexp(t, `Components with findings / total\s+\|\s+2\s*/\s*2`, string(page))
	require.NotContains(t, string(page), "Additional components to update immediately")
}

func TestPDFRemediationOrderListsEveryScoredComponent(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext required to verify PDF remediation order")
	}
	bom := ssbom.FormattedSBOM{
		ReportSource: &ssbom.ReportSource{Status: ssbom.QueryCompleted},
		ComponentInfo: map[string]ssbom.Component{
			"first": {Name: "rank-first", Version: "2.0", Vulns: []ssbom.Vuln{
				{ID: "TEST-1", CVSSScore: "8.8", EPSS: "0.2"},
				{ID: "TEST-2", CVSSScore: "10", EPSS: "0.02"},
			}},
			"second": {Name: "rank-second", Version: "2.0", Vulns: []ssbom.Vuln{
				{ID: "TEST-3", CVSSScore: "9.8", EPSS: "0.15"},
			}},
			"missing": {Name: "rank-missing", Version: "2.0", Vulns: []ssbom.Vuln{
				{ID: "TEST-4", CVSSScore: "7.5"},
			}},
			"zero": {Name: "rank-zero", Version: "2.0", Vulns: []ssbom.Vuln{
				{ID: "TEST-5", CVSSScore: "0"},
			}},
			"clean": {Name: "rank-clean", Version: "2.0"},
		},
	}
	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			doc := &document{language: lang}
			var output bytes.Buffer
			require.NoError(t, Generate(&output, Report{Language: lang, SBOM: bom}))
			cmd := exec.Command(extract, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
			cmd.Stdin = &output
			raw, err := cmd.Output()
			require.NoError(t, err)
			first, remaining, found := strings.Cut(string(raw), "\f")
			require.True(t, found)
			require.Contains(t, first, doc.label("View remediation order", "查看修補順序表"))
			table, _, found := strings.Cut(remaining, doc.label("Analysis summary", "分析摘要"))
			require.True(t, found)
			table = strings.Join(strings.Fields(table), " ")
			require.Contains(t, table, doc.label("Ranking factors", "排序依據"))
			require.NotContains(t, table, "rank-clean")
			order := []string{"1 rank-first", "2 rank-second", "3 rank-missing", "4 rank-zero"}
			require.Contains(t, table, doc.label("CVSS: 0 (None)", "CVSS：0（無）"))
			require.Contains(t, string(raw), doc.label("Component maximum: CVSS 10", "元件最高 CVSS 10"))
			last := -1
			for _, row := range order {
				position := strings.Index(table, row)
				require.Greater(t, position, last, table)
				last = position
			}
		})
	}
}

func TestRemediationHomepageKEVEvidence(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF homepage")
	}
	checked := time.Date(2026, 11, 23, 1, 2, 3, 0, time.UTC)
	legacy := ssbom.Vuln{ID: "CVE-2025-0001"}
	listed := ssbom.Vuln{ID: "CVE-2025-0002", CVEIDs: []string{"CVE-2025-0002"},
		KEV: ssbom.KEVListed, KEVCVE: "CVE-2025-0002"}
	unlisted := ssbom.Vuln{ID: "CVE-2025-0003", CVEIDs: []string{"CVE-2025-0003"}, KEV: ssbom.KEVUnlisted}
	for _, tc := range []struct {
		name      string
		findings  []ssbom.Vuln
		checked   *time.Time
		count     string
		confirmed bool
		kevCount  string
	}{
		{"legacy CVE", []ssbom.Vuln{legacy}, nil, "Unknown", false, "Unknown"},
		{"legacy CVE alongside checked CVE", []ssbom.Vuln{legacy, listed}, &checked, "At least 1", true, "At least 1"},
		{"KEV with legacy display version", []ssbom.Vuln{listed}, &checked, "Unknown", false, "1"},
		{"checked CVE and finding without CVE", []ssbom.Vuln{unlisted, {ID: "GHSA-test"}}, &checked, "0", false, "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bom := ssbom.FormattedSBOM{
				ReportSource: &ssbom.ReportSource{Status: ssbom.QueryCompleted, KEVCheckedAt: tc.checked},
				ComponentInfo: map[string]ssbom.Component{
					"example": {Name: "example", Version: "1.0.0", Vulns: tc.findings},
				},
			}
			if tc.confirmed {
				component := bom.ComponentInfo["example"]
				component.InstalledVersion = pdfConfirmedVersion("example", component.Version)
				bom.ComponentInfo["example"] = component
			}
			var output bytes.Buffer
			require.NoError(t, Generate(&output, Report{Language: English, SBOM: bom}))
			cmd := exec.Command(extract, "-enc", "UTF-8", "-eol", "unix", "-raw", "-", "-")
			cmd.Stdin = &output
			page, err := cmd.Output()
			require.NoError(t, err)
			text := strings.Join(strings.Fields(string(page)), " ")
			require.Contains(t, text, "Components to update immediately | "+tc.count)
			require.Contains(t, text, "CVEs listed in CISA KEV "+tc.kevCount)
			if tc.name == "KEV with legacy display version" {
				require.Contains(t, text, "No verified version")
				require.Regexp(t, `Confirm the installed .{0,50}version and exposure[.]`, text)
				require.Contains(t, text, "Coverage unverified")
			}
		})
	}
}

func TestGenerateSearchableMultilingualPDF(t *testing.T) {
	generatedAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	name := "元件名稱/" + strings.Repeat("long-package-", 35)
	bom := ssbom.FormattedSBOM{
		Dependency:       map[string][]string{name: {"urgent"}},
		ComponentToLevel: map[string]int{"urgent": 1},
		ComponentInfo: map[string]ssbom.Component{
			name: {Name: name, Version: "1.0",
				Vulns: []ssbom.Vuln{{ID: "TEST-EX-SBOM-0001", CVSSScore: "8.4", EPSS: "0.02", LEV: "0.937221", SuggestFixVersion: "9.9.9",
					Summary: "弱點摘要", Details: strings.Repeat("跨頁內容 Mixed-language text. ", 400) + "末頁標記"}}},
			"urgent": {Name: "urgent-package", Version: "1.0.0", InstalledVersion: pdfConfirmedVersion("urgent-package", "1.0.0"), Vulns: []ssbom.Vuln{
				{ID: "CVE-2024-0001", CVSSScore: "8.0", KEV: ssbom.KEVListed, KEVCVE: "CVE-2024-0001", CVEIDs: []string{"CVE-2024-0001"},
					RepairEvidence: &ssbom.RepairEvidence{AdvisoryID: "CVE-2024-0001", Ecosystem: "npm", Package: "urgent-package", Installed: "1.0.0",
						Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: "1.2.3"}}}},
				{ID: "CVE-2024-0002", CVSSScore: "6.5", KEV: ssbom.KEVListed, KEVCVE: "CVE-2024-0002", CVEIDs: []string{"CVE-2024-0002"}},
			}},
		},
		ReportSource: &ssbom.ReportSource{
			FileName: "來源測試.json", FileSHA256: strings.Repeat("e", 64),
			Specification: "CycloneDX 1.7", Status: ssbom.QueryPartial, QueriedAt: &generatedAt,
		},
	}
	for _, tc := range []struct{ language, title, count string }{
		{English, "Software Bill of Materials (SBOM) Analysis Report", "3 component-vulnerability records"},
		{TraditionalChinese, "軟體物料清單（SBOM）分析報告", "3 筆元件弱點紀錄"},
	} {
		t.Run(tc.language, func(t *testing.T) {
			var output bytes.Buffer
			err := generateUntagged(&output, Report{Project: domain.ProjectInfo{ID: 12, Name: "測試專案"},
				Version: "候選版", GeneratedAt: generatedAt, Language: tc.language, SBOM: bom})
			require.NoError(t, err)
			require.True(t, bytes.HasPrefix(output.Bytes(), []byte("%PDF-")))
			require.Contains(t, output.String(), "/ToUnicode")
			require.Contains(t, output.String(), "/FontFile2")
			if command, err := exec.LookPath("pdftotext"); err == nil {
				cmd := exec.Command(command, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
				cmd.Stdin = bytes.NewReader(output.Bytes())
				result, err := cmd.Output()
				require.NoError(t, err)
				text := string(result)
				require.GreaterOrEqual(t, strings.Count(text, "\f"), 3)
				require.Contains(t, text, tc.title)
				firstPage := strings.Split(text, "\f")[0]
				require.NotContains(t, firstPage, "If only action 1 is completed")
				require.NotContains(t, firstPage, "若本輪只完成第 1 項")
				require.NotContains(t, firstPage, "100% · KEV")
				doc := &document{language: tc.language}
				details := text[len(firstPage):]
				for _, label := range []string{
					doc.label("Remediation summary", "修補摘要"),
					doc.label("Remediation tasks Findings expected to be addressed Findings to follow up 2 1/3 2", "修補工作項數 建議版本預計涵蓋的弱點紀錄 仍需追蹤的弱點紀錄 2 1/3 2"),
					doc.label("Coverage counts include only recorded findings.", "涵蓋數僅計已取得的弱點紀錄。"),
				} {
					require.Contains(t, strings.Join(strings.Fields(firstPage), " "), label)
				}
				require.NotContains(t, firstPage, doc.label("First remediation task", "第一項修補工作"))
				require.Contains(t, details, doc.label("Expected fixes and next", "預計修補與下一步"))
				require.NotContains(t, details, doc.label("Remediation details", "修補交辦明細"))
				require.Contains(t, details, doc.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）"))
				require.Contains(t, text[len(firstPage):], doc.label("Ranking policy", "排序規則"))
				if tc.language == TraditionalChinese {
					require.Contains(t, firstPage, "資料不完整")
					require.Contains(t, text, "尚無可確認版本")
					require.Contains(t, text, "公告候選版本")
				} else {
					require.Contains(t, firstPage, "Evidence incomplete")
					require.Contains(t, text, "No verified version")
					require.Contains(t, text, "Advisory candidates")
				}
				require.Contains(t, text, tc.count)
				require.Contains(t, text, "9.9.9")
				require.NotContains(t, text, "0.937221")
				if tc.language == TraditionalChinese {
					require.Contains(t, details, "1. urgent-package 1.0.0")
					require.Regexp(t, `確認上游\s*相依元件`, details)

					require.Regexp(t, `預計涵蓋的 KEV 弱點\s+\|\s+CVE-2024-0001\s+未確認涵蓋的 KEV 弱點\s+\|\s+CVE-2024-0002`, details)
					require.Contains(t, text, "LEV | 未取得或未驗證")
					require.Contains(t, text, "至少 2%（取自 EPSS）")
					require.Regexp(t, `修補情形[ \t]+預計可修補`, text)
					require.Regexp(t, `修補情形[ \t]+尚未確認涵蓋`, text)
				} else {
					require.Contains(t, details, "1. urgent-package 1.0.0")
					require.Regexp(t, `(?:Identify|Confirm) the parent(?:\s+dependency)?`, details)

					require.Regexp(t, `KEV findings expected to be addressed\s+\|\s+CVE-2024-0001\s+KEV findings without confirmed coverage\s+\|\s+CVE-2024-0002`, details)
					require.Contains(t, text, "LEV | Unavailable or unverified")
					require.Contains(t, text, "At least 2% (from EPSS)")
					require.Regexp(t, `Fix status[ \t]+Expected to address this finding`, text)
					require.Regexp(t, `Fix status[ \t]+Coverage not established`, text)
				}
				for _, value := range []string{"測試專案", "候選版", "來源測試.json", strings.Repeat("e", 64), "TEST-EX-SBOM-0001", "跨頁內容", doc.label("See the original advisory for full details.", "完整內容請見原始公告")} {
					require.Contains(t, text, value)
				}
				require.NotContains(t, text, "末頁標記")
				require.NotContains(t, text, "未發現已知弱點")
				require.NotContains(t, text, "No known vulnerabilities found")
			}
		})
	}
}

func TestReportEvidenceAndRescanGuidance(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to read the generated report")
	}
	retrieved := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	queried := retrieved.Add(24 * time.Hour)
	generated := queried.Add(24 * time.Hour)
	const cve = "CVE-2024-1000"
	const filename = "source-snapshot.spdx.json"
	for _, lang := range []string{English, TraditionalChinese} {
		d := &document{language: lang}
		for _, saved := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/saved-%t", lang, saved), func(t *testing.T) {
				bom := ssbom.FormattedSBOM{Dependency: map[string][]string{"root": {"b"}},
					ComponentInfo: map[string]ssbom.Component{
						"a": {Vulns: []ssbom.Vuln{{ID: cve, CVSSScore: "8"}}},
						"b": {Vulns: []ssbom.Vuln{{ID: "GHSA-example", CVEIDs: []string{cve}, CVSSScore: "7"}}},
					}}
				if saved {
					bom.ReportSource = &ssbom.ReportSource{Status: ssbom.QueryPartial, QueriedAt: &queried, KEVCatalogVersion: "v42", KEVCheckedAt: &retrieved, FileName: filename, FileSHA256: strings.Repeat("e", 64)}
				}
				var out bytes.Buffer
				require.NoError(t, Generate(&out, Report{Language: lang, SBOM: bom, GeneratedAt: generated}))
				cmd := exec.Command(extract, "-enc", "UTF-8", "-layout", "-", "-")
				cmd.Stdin = &out
				raw, err := cmd.Output()
				require.NoError(t, err)
				text := strings.Join(strings.Fields(string(raw)), " ")
				unrecorded := d.label("Not recorded", "未記錄")
				catalog, catalogTime, queryTime := unrecorded, unrecorded, unrecorded
				if saved {
					require.Contains(t, strings.SplitN(string(raw), "\f", 2)[0], filename)
					catalog, catalogTime, queryTime = "v42", "2026-01-02 03:04:05", "2026-01-03 03:04:05"
				}
				_, afterSummary, ok := strings.Cut(text, d.label("Analysis summary", "分析摘要"))
				require.True(t, ok)
				summary, afterDetails, ok := strings.Cut(afterSummary, d.label("Vulnerability details", "弱點明細"))
				require.True(t, ok)
				require.Contains(t, summary, d.label("lacks usable component-to-component relationships", "缺少可用的元件間相依資料"))
				require.NotContains(t, summary, d.label("CVSS distribution", "CVSS 嚴重性分布"))
				require.Contains(t, summary, d.label("Findings with EPSS ≥ 10% Unknown", "EPSS ≥ 10% 的元件弱點紀錄 資料不足"))
				_, end, ok := strings.Cut(afterDetails, d.label("Ranking method and data limitations", "排序方法與資料限制"))
				require.True(t, ok)
				stats, sources, ok := strings.Cut(end, d.label("Report sources and verification", "報告來源與查核"))
				require.True(t, ok)
				require.Contains(t, stats, d.label("CVSS distribution", "CVSS 嚴重性分布"))
				if saved {
					require.Contains(t, sources, filename)
					require.Contains(t, sources, strings.Repeat("e", 64))
				}
				for _, expected := range []string{
					d.label("CISA KEV catalog version", "CISA KEV 目錄版本") + " " + catalog,
					d.label("KEV catalog retrieved at (UTC)", "KEV 目錄取得時間（UTC）") + " " + catalogTime,
					d.label("Vulnerability query time (UTC)", "弱點查詢時間（UTC）") + " " + queryTime,
					d.label("Generated at (UTC)", "產製時間（UTC）") + " 2026-01-04 03:04:05",
					d.label("1 distinct CVEs in stored findings", "1 個可識別的不同 CVE"),
					d.label("Counts cover stored findings only.", "數字僅涵蓋已儲存的弱點紀錄"),
					d.label("If the component is absent", "若新版 SBOM 未列出該元件"),
				} {
					require.Contains(t, text, expected)
				}
			})
		}
	}
}

func TestFormatReportFileName(t *testing.T) {
	created := time.Date(2026, 11, 22, 10, 23, 42, 0, time.UTC)
	require.Equal(t, "正式版_1_2_report_20261122_102342.pdf", FileName("正式版/1\n2", created))
	require.Equal(t, "sbom_report_20261122_102342.pdf", FileName("   ", created))
}

func TestGenerateRepeatsInventoryHeadingsAndPreservesRowsAcrossPages(t *testing.T) {
	tool, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify paginated inventory content")
	}
	const segmentCount = 360
	segments := make([]string, segmentCount)
	for i := range segments {
		segments[i] = fmt.Sprintf("row-segment-%03d", i)
	}
	segmentPattern := regexp.MustCompile(`row-segment-\d{3}`)
	for _, tc := range []struct {
		language, section string
		columns           []string
	}{
		{English, "Component inventory", []string{"Component", "Version", "Scope", "License", "Findings"}},
		{TraditionalChinese, "元件清單", []string{"元件", "版本", "類型", "授權", "弱點數"}},
	} {
		t.Run(tc.language, func(t *testing.T) {
			columnPatterns := make([]string, len(tc.columns))
			for i, column := range tc.columns {
				columnPatterns[i] = regexp.QuoteMeta(column)
			}
			headingRow := regexp.MustCompile(`(?m)^[ \t]*` + strings.Join(columnPatterns, `[ \t]+`) + `[ \t]*$`)
			var output bytes.Buffer
			bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
				"a": {Name: "before-inventory-row", Version: "before-version"},
				"b": {Name: strings.Join(segments, " "), Version: "spanning-version"},
				"c": {Name: "after-inventory-row", Version: "after-version"},
			}}
			require.NoError(t, generateUntagged(&output, Report{Language: tc.language, SBOM: bom}))
			command := exec.Command(tool, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
			command.Stdin = bytes.NewReader(output.Bytes())
			result, err := command.CombinedOutput()
			require.NoError(t, err, string(result))
			text := string(result)
			require.Equal(t, segments, segmentPattern.FindAllString(text, -1))
			spanningPages := 0
			for _, page := range strings.Split(text, "\f") {
				firstSegment := segmentPattern.FindStringIndex(page)
				if firstSegment == nil {
					continue
				}
				spanningPages++
				_, afterSection, found := strings.Cut(page[:firstSegment[0]], tc.section)
				require.True(t, found, "missing inventory section heading on page %d", spanningPages)
				require.Regexp(t, headingRow, afterSection, "missing inventory column headings on page %d", spanningPages)
			}
			require.GreaterOrEqual(t, spanningPages, 2)
			for _, marker := range []string{"before-inventory-row", "before-version", "spanning-version", "after-inventory-row", "after-version"} {
				require.Equal(t, 1, strings.Count(text, marker), marker)
			}
			require.Less(t, strings.Index(text, "before-inventory-row"), strings.Index(text, segments[0]))
			require.Greater(t, strings.Index(text, "after-inventory-row"), strings.Index(text, segments[segmentCount-1]))
		})
	}
}

func TestGeneratePreservesOriginalTextForUnavailableGlyphs(t *testing.T) {
	for _, language := range []string{English, TraditionalChinese} {
		t.Run(language, func(t *testing.T) {
			var output bytes.Buffer
			report := Report{
				Project:  domain.ProjectInfo{Name: "𠮷祥專案"},
				Version:  "release-🧪-1",
				Language: language,
				SBOM:     ssbom.FormattedSBOM{Components: []string{"測試𠮷元件", "control\u202Etest"}},
			}
			require.NoError(t, generateUntagged(&output, report))
			require.True(t, bytes.HasPrefix(output.Bytes(), []byte("%PDF-1.4")))
			if tool, err := exec.LookPath("pdftotext"); err == nil {
				command := exec.Command(tool, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
				command.Stdin = bytes.NewReader(output.Bytes())
				result, err := command.CombinedOutput()
				require.NoError(t, err, string(result))
				for _, original := range []string{"𠮷祥專案", "release-🧪-1", "測試𠮷元件", "control[U+202E]test"} {
					require.Contains(t, string(result), original)
				}
			}
		})
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("write failed")
}

func TestGeneratePropagatesWriteFailure(t *testing.T) {
	require.ErrorContains(t, generateUntagged(failingWriter{}, Report{GeneratedAt: time.Now()}), "write failed")
}

func TestRemediationHomepageStaysConciseWithManyKEVFindings(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF homepage")
	}

	findings := make([]ssbom.Vuln, 96)
	for i := range findings {
		id := fmt.Sprintf("CVE-2099-%04d", 1000+i)
		findings[i] = ssbom.Vuln{ID: id, CVEIDs: []string{id}, KEV: ssbom.KEVListed, KEVCVE: id}
	}
	for _, lang := range []string{TraditionalChinese, English} {
		t.Run(lang, func(t *testing.T) {
			var output bytes.Buffer
			bom := ssbom.FormattedSBOM{
				ComponentInfo: map[string]ssbom.Component{
					"one": {Name: "first-" + strings.Repeat("long-component-name-", 36), Version: "1.0.0", InstalledVersion: pdfConfirmedVersion("first", "1.0.0"), Vulns: findings},
				},
			}
			require.NoError(t, generateUntagged(&output, Report{Language: lang, SBOM: bom}))

			command := exec.Command(extract, "-enc", "UTF-8", "-eol", "unix", "-layout", "-", "-")
			command.Stdin = &output
			extracted, err := command.Output()
			require.NoError(t, err)
			homepage, details, _ := strings.Cut(string(extracted), "\f")
			doc := &document{language: lang}
			require.NotContains(t, homepage, doc.label("If only action 1 is completed", "若本輪只完成第 1 項"))
			require.Regexp(t, doc.label(`Remediation tasks[^\n]+Findings to follow up\s+1\s+0\s*/\s*96\s+96`, `修補工作項數[^\n]+仍需追蹤的弱點紀錄\s+1\s+0\s*/\s*96\s+96`), homepage)
			require.Contains(t, details, doc.label("Expected fixes and next", "預計修補與下一步"))
			require.NotContains(t, details, doc.label("Remediation details", "修補交辦明細"))
			require.NotContains(t, homepage, "CVE-2099-1095")
			for _, finding := range findings {
				require.Contains(t, details, finding.ID)
			}
		})
	}
}

func TestFindingContinuationWithLongImportedIdentifiers(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify continued finding headings")
	}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"long": {
			Name: strings.Repeat("long-component-", 1200), Version: "1.0.0",
			Vulns: []ssbom.Vuln{{
				ID: "TEST-CONTINUED-" + strings.Repeat("x", 20000), CVSSScore: "9.0",
				EPSS: "0.2", Summary: "continuation evidence marker",
			}},
		},
	}}
	var output bytes.Buffer
	require.NoError(t, Generate(&output, Report{Language: English, SBOM: bom}))
	cmd := exec.Command(extract, "-layout", "-", "-")
	cmd.Stdin = &output
	raw, err := cmd.Output()
	require.NoError(t, err)
	found := false
	for _, page := range strings.Split(string(raw), "\f") {
		if strings.Contains(page, "continuation evidence marker") {
			require.Contains(t, page, "1. long-component-")
			require.Contains(t, page, "(continued)")
			require.Contains(t, page, "TEST-CONTINUED-")
			found = true
		}
	}
	require.True(t, found)
}

func TestFindingDetailsStartEachRankOnItsOwnPage(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify component detail pages")
	}
	fixture := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"a": {Name: "alpha-fixture", Version: "1.0.0", Vulns: []ssbom.Vuln{{
			ID: "CVE-2024-41001", CVSSScore: "9.0", OtherFixVersions: strings.Repeat("4.0.0, ", 2500),
		}}},
		"b": {Name: "beta-fixture", Version: "2.0.0", Vulns: []ssbom.Vuln{{
			ID: "CVE-2024-41002", CVSSScore: "8.0",
		}}},
	}}
	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			var output bytes.Buffer
			require.NoError(t, Generate(&output, Report{Language: lang, SBOM: fixture}))
			cmd := exec.Command(extract, "-layout", "-", "-")
			cmd.Stdin = &output
			raw, err := cmd.Output()
			require.NoError(t, err)
			d := &document{language: lang}
			var first, second int
			inDetails := false
			for _, page := range strings.Split(string(raw), "\f") {
				text := strings.Join(strings.Fields(page), " ")
				heading := d.label("Vulnerability details", "弱點明細")
				inventory := d.label("Component inventory", "元件清單")
				if !inDetails {
					inDetails = strings.Contains(text, heading)
					if !inDetails {
						continue
					}
				}
				if strings.Contains(text, inventory) {
					require.NotContains(t, text, heading)
					require.NotContains(t, text, "CVE-2024-41002")
					break
				}
				require.Contains(t, text, heading)
				require.NotContains(t, text, d.label("Analysis summary", "分析摘要"))
				require.NotContains(t, text, d.label("Component inventory", "元件清單"))
				require.Contains(t, text, d.label("Target version", "建議升級版本"))
				switch {
				case strings.Contains(text, "1. alpha-fixture 1.0.0"):
					require.Zero(t, second)
					require.NotContains(t, text, "beta-fixture")
					first++
					if first > 1 {
						require.Contains(t, text, d.label("CVE-2024-41001 (continued)", "CVE-2024-41001（續）"))
					}
				case strings.Contains(text, "2. beta-fixture 2.0.0"):
					require.NotContains(t, text, "alpha-fixture")
					require.Contains(t, text, "CVE-2024-41002")
					second++
				default:
					t.Fatalf("detail page without a component header: %s", text)
				}
			}
			require.Greater(t, first, 1)
			require.Equal(t, 1, second)
		})
	}
}

func TestFindingTablesKeepGroupedCoverageAndIndividualStatuses(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify finding tables")
	}

	const coveredID, affectedID, unknownID = "CVE-2025-10001", "CVE-2025-10002", "CVE-2025-10003"
	findings := []ssbom.Vuln{
		{ID: coveredID, CVEIDs: []string{coveredID}, CVSSScore: "8.7", EPSS: "0.2",
			RepairEvidence: &ssbom.RepairEvidence{AdvisoryID: coveredID, Ecosystem: "npm", Package: "library", Installed: "1.19.0",
				Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: "1.20.3"}}}},
		{ID: affectedID, CVEIDs: []string{affectedID}, CVSSScore: "6.5", KEV: ssbom.KEVListed, KEVCVE: affectedID,
			RepairEvidence: &ssbom.RepairEvidence{AdvisoryID: affectedID, Ecosystem: "npm", Package: "library", Installed: "1.19.0",
				Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: "2.0.0"}}}},
		{ID: unknownID, CVEIDs: []string{unknownID}, CVSSScore: "3.2"},
	}
	c := ssbom.Component{Name: "library", Version: "1.19.0", InstalledVersion: pdfConfirmedVersion("library", "1.19.0"), Vulns: findings}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{"one": c, "two": c}}

	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			var out bytes.Buffer
			require.NoError(t, Generate(&out, Report{Language: lang, SBOM: bom}))
			cmd := exec.Command(extract, "-layout", "-", "-")
			cmd.Stdin = &out
			raw, err := cmd.Output()
			require.NoError(t, err)
			d := document{language: lang}
			_, details, ok := strings.Cut(string(raw), d.label("Vulnerability details", "弱點明細"))
			require.True(t, ok)
			require.Contains(t, details, "1. library 1.19.0")
			require.Regexp(t, `(?m)^npm · library\s+1\.19\.0\s+1\.20\.3`, details)
			require.Contains(t, details, d.label("Expected fixes: 2", "預計修補 2 筆"))
			require.Contains(t, details, d.label("Follow-up findings: 4", "另有 4 筆需追蹤"))
			require.Contains(t, details, d.label("Confirm deployment and exposure.", "確認實際部署與曝險。"))
			require.Contains(t, details, d.label("Follow up on remaining KEV findings.", "繼續追蹤尚未確認涵蓋的 KEV 弱點。"))
			require.Equal(t, 3, strings.Count(details, d.label("Fix status", "修補情形")))

			for _, tc := range []struct{ id, status string }{
				{coveredID, d.label("Expected to address this finding", "預計可修補")},
				{affectedID, d.label("Advisory still lists this version as affected", "公告顯示仍受影響")},
				{unknownID, d.label("Coverage not established", "尚未確認涵蓋")},
			} {
				require.Regexp(t, `(?m)^`+tc.id+`[^\n]*\n`+
					regexp.QuoteMeta(d.label("Fix status", "修補情形"))+`[ \t]+`+regexp.QuoteMeta(tc.status), details)
			}
		})
	}
}
