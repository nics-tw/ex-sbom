// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"ex-sbom/internal/domain"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestFileName(t *testing.T) {
	created := time.Date(2026, 11, 22, 10, 23, 42, 0, time.UTC)
	require.Equal(t, "正式版_1_2_report_20261122_102342.pdf", FileName("正式版/1\n2", created))
	require.Equal(t, "sbom_report_20261122_102342.pdf", FileName("   ", created))
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

func TestGeneratePropagatesWriteFailure(t *testing.T) {
	require.ErrorContains(t, Generate(failingWriter{}, Report{GeneratedAt: queryTime}), "write failed")
}

func TestReportIsTagged(t *testing.T) {
	for language, tag := range map[string]string{TraditionalChinese: "zh-TW", English: "en"} {
		report := state{sbom: inventoryOf(portal(3, 3, 1, nil)...), project: "示範專案"}.report(language)
		result := render(t, report)
		raw := string(result.raw)
		require.True(t, strings.HasPrefix(raw, "%PDF-1.4"))
		for _, part := range []string{"/MarkInfo", "/StructTreeRoot", "/Lang (" + tag, "/DisplayDocTitle true", "/Outlines", "/CreationDate", "/ModDate", "<pdfuaid:part>1</pdfuaid:part>", "/S /H1", "/S /TH", "/Scope /Column", "/S /Link"} {
			require.Contains(t, raw, part, language)
		}
		require.NotContains(t, raw, "beginbfrange\n<0000> <FFFF>")
	}
}

func TestPageReferencesPointAtTheirTargets(t *testing.T) {
	result := render(t, state{sbom: inventoryOf(portal(32, 200, 40, nil)...)}.report(TraditionalChinese))
	page := func(pattern string) int {
		found := regexp.MustCompile(pattern).FindStringSubmatch(result.extracted())
		require.NotNil(t, found, pattern)
		n := 0
		_, err := fmt.Sscan(found[1], &n)
		require.NoError(t, err)
		return n
	}
	require.Equal(t, result.pageOf("附錄 A：怎麼讀這份報告"), page(`依處理等級排序（判定方式見第 (\d+) 頁）`))
	require.Equal(t, result.pageOf("附錄 B：查詢範圍與限制"), page(`查詢範圍與限制在第 (\d+) 頁`))
	require.Equal(t, result.pageOf("附錄 C：元件清單"), page(`元件清單在第 (\d+) 頁`))
	require.Equal(t, result.pageOf("附錄 D：弱點說明"), page(`弱點說明在第 (\d+) 頁`))
	require.Equal(t, result.pageOf("這 40 個元件不計入弱點數量"), page(`還不能確定有沒有弱點，原因見第 (\d+) 頁`))
	require.Contains(t, result.pages[page(`demo-package-01 1\.0\.0\nnpm · 1 筆弱點 · 說明見第 (\d+) 頁`)-1].extracted, "CVE-2099-01000\ndemo-package-01")
	require.Contains(t, result.pages[0].visible, fmt.Sprintf("共 %d 頁", len(result.pages)))
}

func requireReadableLayout(t *testing.T, result readReport) {
	t.Helper()
	fonts, err := loadFonts()
	require.NoError(t, err)
	m, err := newMetrics(fonts)
	require.NoError(t, err)
	for n, page := range result.pages {
		type box struct {
			placedText
			right float64
		}
		var boxes []box
		for _, text := range page.placed {
			b := box{text, text.x + m.measure(strings.TrimRight(text.text, " "), font{size: text.size})}
			require.True(t, b.x > 40 && b.right < 552 && b.y > 20 && b.y < pageHeight-20, "page %d: %q is outside the page", n+1, b.text)
			for _, other := range boxes {
				near := max(b.y-other.y, other.y-b.y) < 0.8*min(b.size, other.size)
				require.False(t, near && b.x+1 < other.right && other.x+1 < b.right, "page %d: %q covers %q", n+1, b.text, other.text)
			}
			boxes = append(boxes, b)
		}
		body := slices.DeleteFunc(boxes, func(b box) bool { return b.size < 9 })
		for _, b := range body {
			require.Greater(t, b.y, pageHeight-pageBottom-3, "page %d: %q runs into the footer", n+1, b.text)
		}
	}
}

func TestSectionsAgreeOnTheNumbers(t *testing.T) {
	shared := installed("demo-shared", "1.0.0", repairable(finding2099(1, "7.5", "0.02"), "demo-shared", "1.0.0", "1.0.5"), repairable(finding2099(2, "5.5", "0.02"), "demo-shared", "1.0.0", "1.0.5"))
	atLeast := finding2099(5, "4.0", "0.02")
	atLeast.EPSSPartial = true
	report := state{sbom: inventoryOf(
		installed("demo-app", "1.0.0"), shared, shared,
		installed("demo-exploited", "1.0.0", inKEV(finding2099(3, "9.8", "0.9", "2.0.0")), finding2099(4, "", "0.02")),
		installed("demo-low", "1.0.0", finding2099(6, "3.1", "0.02")),
		installed("demo-medium", "1.0.0", atLeast, finding2099(7, "", "0.02")),
		installed("demo-malware", "1.0.0", malware(1)), skipped("demo-internal", "1.0.0", ssbom.QueryReasonMissingPURL),
	)}.report(TraditionalChinese)
	result := render(t, report)
	blankLines := regexp.MustCompile(` *\n+`)
	first, said := blankLines.ReplaceAllString(result.pages[0].extracted, "\n"), blankLines.ReplaceAllString(result.extracted(), "\n")
	for _, text := range []string{
		"共 8 個元件\n5\n有弱點\n1\n惡意套件\n1\n未發現已知弱點\n1\n未查詢",
		"5 個有弱點的元件中，1 個元件有弱點已被用來攻擊。",
		"重大\n1\n高\n2\n中\n1\n低\n1\n未知\n0\n",
		"2\n有建議版本\n1\n只有公告列出的版本\n2\n公告未列修補版本",
	} {
		require.Contains(t, first, text)
	}
	for _, text := range []string{
		"8 個元件：7 個已查詢，1 個未查詢",
		"次優先\n2 個元件", "共 2 個元件", "預計修補全部 4 筆（每個 2 筆）",
		"預計修補 1 筆，含已知遭利用的弱點；還剩 1 筆（沒有分數）。跨主版，可能不相容",
		"中\n可能更高\n", "EPSS 至少 2%",
		"共 9 筆弱點和 1 筆惡意套件公告，順序和弱點明細相同。說明節錄自公告原文。", "修補版本：建議版本可修補 4、只有公告列出的版本 1、公告未列 4\n",
		"嚴重程度：重大 1、高 2、中 3、低 1、未知 2",
	} {
		require.Contains(t, said, text)
	}
}

func TestIdentifiersLinkToTheirDescriptions(t *testing.T) {
	result := render(t, state{sbom: inventoryOf(portal(40, 1, 0, nil)...)}.report(English))
	objects, err := readObjects(result.raw)
	require.NoError(t, err)
	pages := map[string]int{}
	for id := 1; id < objects.next; id++ {
		if strings.Contains(objects.bodies[id], "/Type /Page\n") {
			pages[fmt.Sprint(id)] = len(pages) + 1
		}
	}
	targets := regexp.MustCompile(`/StructParent \d+ /Dest \[(\d+) 0 R /XYZ`).FindAllStringSubmatch(string(result.raw), -1)
	require.Len(t, targets, 40)
	described := result.pages[result.pageOf("Appendix D: Vulnerability descriptions")-1:]
	perPage := map[int]int{}
	for _, target := range targets {
		perPage[pages[target[1]]]++
	}
	for i, page := range described {
		n := len(result.pages) - len(described) + i + 1
		require.Equal(t, strings.Count(page.extracted, "Published 2026-05-12"), perPage[n], "page %d", n)
	}
}

func TestTitleKeepsRareCharacters(t *testing.T) {
	raw := string(render(t, Report{Project: domain.ProjectInfo{Name: "𠮷祥\x01專案"}, Language: TraditionalChinese}).raw)
	require.Contains(t, raw, "/Title <FEFFD842DFB7")
	require.Contains(t, raw, "𠮷祥 專案")
	require.NotContains(t, raw[strings.Index(raw, "<x:xmpmeta"):strings.Index(raw, "</x:xmpmeta>")], "\x01")
}

func TestLinesBreakAtClauses(t *testing.T) {
	fonts, err := loadFonts()
	require.NoError(t, err)
	m, err := newMetrics(fonts)
	require.NoError(t, err)
	for text, want := range map[string]string{
		"如果是惡意版本：停止使用並移除，可改用其他套件。":                 "如果是惡意版本：停止使用並移除，\n可改用其他套件。",
		"每個元件預計修補 120 筆，含已知遭利用的弱點；":                "每個元件預計修補 120 筆，\n含已知遭利用的弱點；",
		"預計修補 9 筆，還剩 3 筆（最高：重大；1 筆沒有分數）":           "預計修補 9 筆，\n還剩 3 筆（最高：重大；1 筆沒有分數）",
		"由 demo-abc-defg-hijk-lmnop-qrst（順位 28）帶入": "由 demo-abc-defg-hijk-lmnop-qrst\n（順位 28）帶入",
		"可向供應者確認修補時程與緩解措施，或停用、限制受影響功能":             "可向供應者確認修補時程與緩解措施，\n或停用、限制受影響功能",
		"預計修補全部 2 筆": "預計修補全部 2 筆",
		"預計修補 4 筆，還剩 2 筆（最高：高；1 筆沒有分數）。跨主版，可能不相容": "預計修補 4 筆，\n還剩 2 筆（最高：高；1 筆沒有分數）。\n跨主版，可能不相容",
		"預計修補 1 筆，還剩 1 筆（最高：中）。跨主版，可能不相容。":        "預計修補 1 筆，還剩 1 筆（最高：中）。\n跨主版，可能不相容。",
	} {
		require.Equal(t, want, m.breakAtClauses(text, bodyFont, 180))
	}
	require.Equal(t, "每個元件預計修補 12 筆，還剩 3 筆，\n含已知遭利用的弱點\n（最高：重大；1 筆沒有分數）。",
		m.breakAtClauses("每個元件預計修補 12 筆，還剩 3 筆，含已知遭利用的弱點（最高：重大；1 筆沒有分數）。", bodyFont, 180))
	require.Equal(t, "Expected fixes: 1 of 2; 1 left\n(max: Medium). New major version,\nmay be incompatible",
		m.breakAtClauses("Expected fixes: 1 of 2; 1 left (max: Medium). New major version, may be incompatible", bodyFont, 160))
	require.Equal(t, "KEV 未比對、\n沒有 EPSS 分數", m.breakAtClauses("KEV 未比對、沒有 EPSS 分數", bodyFont, 104))
}

func TestWrappedNamesReadAsOnePiece(t *testing.T) {
	name := "@demo-platform/session-replay-browser-instrumentation-with-a-long-name"
	result := render(t, state{sbom: inventoryOf(installed(name, "1.0.0", finding2099(1, "9.8", "0.02")), installed("demo-app", "1.0.0"))}.report(TraditionalChinese))
	for _, page := range []int{result.pageOf("修補順序表"), result.pageOf("附錄 C：元件清單")} {
		require.Contains(t, result.pages[page-1].extracted, name)
	}
}

func TestTextsInOneTagStayApart(t *testing.T) {
	name := strings.Repeat("very-long-scope/component-name-that-keeps-going.", 60)
	tagged := render(t, state{sbom: inventoryOf(installed("demo-lib", "1.2.0", finding2099(1, "9.8", "0.02", "9.0.0")),
		installed("demo-half", "1.0.0", finding2099(2, "5.0", "0.02"), finding2099(3, "", "0.02")),
		installed(name, "3.0.0", finding2099(4, "7.5", "0.02")))}.report(TraditionalChinese)).tagged
	for _, text := range []string{
		"\n3 有弱點\n", "\n重大 1\n", "\n次優先\n2 個元件\n", "\ndemo-lib\n目前 1.2.0\n", "\n中\n可能更高\n", "\n9.0.0\n公告列出\n",
		"\nCVSS v3.1 重大 9.8 EPSS 2%，未列入 KEV 沒有 LEV 資料 修補版本：公告列出 9.0.0\n", " 開啟原始公告\n", "\n" + name + "\n目前 3.0.0\n",
	} {
		require.Contains(t, tagged, text)
	}
}

func TestCharactersWithoutGlyphsStaySearchable(t *testing.T) {
	report := Report{Project: domain.ProjectInfo{Name: "𠮷祥專案"}, Version: "release-🧪-1", Language: TraditionalChinese,
		SBOM: ssbom.FormattedSBOM{Components: []string{"測試𠮷元件", "control\u202Etest"}}}
	result := render(t, report)
	for _, original := range []string{"𠮷祥專案", "release-🧪-1", "測試𠮷元件", "control[U+202E]test"} {
		require.Contains(t, result.extracted(), original)
	}
	require.Contains(t, result.visible(), "[U+1F9EA]")
	require.Contains(t, result.extracted(), "報告字型沒有的字元以碼位顯示")
}

func TestVeryLongIdentifiersContinueWithoutLoss(t *testing.T) {
	t.Parallel()
	id := "TEST-CONTINUED-" + strings.Repeat("x", 20000)
	name := strings.Repeat("long-component-", 1200)
	fixes := make([]string, 2500)
	for i := range fixes {
		fixes[i] = fmt.Sprintf("2.%d.0", i)
	}
	c := installed(name, "1.0.0", ssbom.Vuln{ID: id, CVSSScore: "9.0", EPSS: "0.2", Summary: "Evidence marker", FixVersions: fixes})
	result := render(t, state{sbom: inventoryOf(c)}.report(English))
	visible := strings.ReplaceAll(result.visible(), "\n", "")
	require.GreaterOrEqual(t, strings.Count(visible, "x"), 2*20000)
	require.Contains(t, result.extracted(), "Evidence marker")
	require.Contains(t, visible, "2.2499.0")
	for i, page := range result.pages {
		require.NotEmpty(t, strings.TrimSpace(page.extracted), "page %d", i+1)
	}
}

func TestInventoryKeepsEveryRowAcrossPages(t *testing.T) {
	var components []ssbom.Component
	for i := range 360 {
		components = append(components, installed(fmt.Sprintf("demo-row-%03d-end", i), "1.0.0"))
	}
	result := render(t, state{sbom: inventoryOf(components...)}.report(English))
	for i := range 360 {
		require.Equal(t, 1, strings.Count(result.extracted(), fmt.Sprintf("demo-row-%03d-end", i)))
	}
	first := result.pageOf("Appendix B: Component inventory")
	for _, page := range result.pages[first:] {
		require.Contains(t, page.visible, "Appendix B: Component inventory (continued)")
		require.Contains(t, page.visible, "License")
	}
}

func TestInventoryMergesOnlyIdenticalNameAndVersion(t *testing.T) {
	a, b := installed("demo-lib", "1.0.0"), installed("demo-lib", "1.0.0")
	b.Licences, b.Vulns = "Apache-2.0", []ssbom.Vuln{finding2099(1, "3.0", "0.01"), finding2099(2, "3.0", "0.01")}
	result := render(t, state{sbom: inventoryOf(installed("demo-app", "1.0.0"), a, a, b, installed("demo-lib", "2.0.0"))}.report(TraditionalChinese))
	said := result.extracted()
	require.Contains(t, said, "demo-lib ×3")
	require.Contains(t, said, "Apache-2.0 ×1")
	require.Contains(t, said, "最多 2 筆")
	require.Contains(t, said, "MIT ×2")
	require.Contains(t, said, "demo-lib\n2.0.0")
}

func TestDescriptionsNameRepeatsAndLinkOnlyToOSV(t *testing.T) {
	v := finding2099(1, "7.5", "0.02")
	v.Details = "### Summary\n\n```js\nfoo\n```\n| h | j |\n|---|---|\n[Unique explanation](https://example.com/markdown)"
	v.AdvisoryURL = "https://example.org/advisory"
	other := v
	other.Details = "Distinct mitigation"
	unsafe := ssbom.Vuln{ID: `x" onclick=1`, AdvisoryURL: "javascript:alert(1)"}
	result := render(t, state{sbom: inventoryOf(installed("a", "1.0.0", v), installed("b", "2.0.0", v), installed("c", "1.0.0", other, unsafe))}.report(TraditionalChinese))
	raw := string(result.raw)
	require.Contains(t, raw, "/URI (https://osv.dev/vulnerability/GHSA-smp1-0410-0001)")
	require.NotContains(t, raw, "javascript:")
	require.NotContains(t, raw, "example.org")
	said := result.extracted()
	require.Equal(t, 1, strings.Count(said, "Unique explanation"))
	require.Contains(t, said, fmt.Sprintf("說明同前，見第 %d 頁。", result.pageOf("Unique explanation")))
	require.Contains(t, said, "Distinct mitigation")
	for _, mark := range []string{"###", "```", "](http", "| h"} {
		require.NotContains(t, said, mark)
	}
}

func TestAdvisoryAddress(t *testing.T) {
	for _, id := range []string{"GHSA-35jh-r3h4-6jhm", "GO-2024-2687", "PYSEC-2024-1", "RUSTSEC-2024-0001", "MAL-2024-1", "CVE-2024-3094"} {
		require.Equal(t, "https://osv.dev/vulnerability/"+id, advisoryAddress(id))
	}
	for _, id := range []string{"", "x", "GHSA-1 2", "a/../b", "javascript:alert(1)"} {
		require.Empty(t, advisoryAddress(id))
	}
	v := finding2099(1, "7.5", "")
	require.Equal(t, "GHSA-smp1-0410-0001", osvID(v))
	v.Aliases = []string{"PYSEC-2024-1", "GHSA-aaaa-bbbb-cccc"}
	require.Equal(t, "GHSA-aaaa-bbbb-cccc", osvID(v))
	v.RepairEvidence = &ssbom.RepairEvidence{AdvisoryID: "GO-2024-2687"}
	require.Equal(t, "GO-2024-2687", osvID(v))
}

func TestAdvisoryText(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"", ""},
		{"go_some_path in plain text", "go_some_path in plain text"},
		{"### Impact\n**bold** *italic* `code` [info](https://example.org)", "Impact: bold italic code info"},
		{"Disable `__debug__` and ``*literal*``.", "Disable __debug__ and *literal*."},
		{"[`__debug__`](https://example.com) or `[id](https://example.org)`", "__debug__ or [id](https://example.org)"},
		{"A\n\n\nB", "A B"},
		{"- one\n- two", "• one • two"},
		{"Before\n~~~js\ncode\n~~~\nafter", "Before after ..."},
		{"### Only a heading", ""},
		{"field_name *italic phrase* field_name", "field_name italic phrase field_name"},
	} {
		require.Equal(t, c.want, advisoryText(c.in), c.in)
	}
	require.Equal(t, "Update to 1.2.3. ...", advisoryText("Update to 1.2.3. "+strings.Repeat("a", maxAdvisoryRunes)))
	require.Equal(t, strings.Repeat("甲", 580)+"。 ...", advisoryText(strings.Repeat("甲", 580)+"。"+strings.Repeat("乙", 80)))
	require.Len(t, []rune(advisoryText(strings.Repeat("甲", 800))), maxAdvisoryRunes+len(" ..."))
}

func TestProbabilityPercent(t *testing.T) {
	for value, want := range map[float64]string{0: "0%", 1: "100%", 0.97: "97%", 0.0004: "0.04%", 0.00012: "0.01%", 0.000095: "0.0095%", 0.000001: "0.0001%"} {
		require.Equal(t, want, probabilityPercent(value))
	}
}

func TestLineBreaks(t *testing.T) {
	fonts, err := loadFonts()
	require.NoError(t, err)
	c, err := newMetrics(fonts)
	require.NoError(t, err)
	lines := func(text string, width float64) []string {
		var shown []string
		for _, line := range c.wrap(text, bodyFont, width).lines {
			text := ""
			for _, r := range line.runs {
				text += r.shown
			}
			shown = append(shown, text)
		}
		return shown
	}
	for _, text := range []string{"可更新到新版本，並確認（相容性）。", "預計修補 4 筆，還剩 1 筆（最高：中；1 筆沒有分數）", "Expected fixes: 1 of 2; 1 left"} {
		for width := 40.0; width < 200; width += 3 {
			got := lines(text, width)
			require.Equal(t, strings.ReplaceAll(text, " ", ""), strings.ReplaceAll(strings.Join(got, ""), " ", ""))
			for i, line := range got {
				require.LessOrEqual(t, c.measure(strings.TrimRight(line, " "), bodyFont), width+0.02)
				if i > 0 {
					require.NotRegexp(t, `^[，。）；]`, line)
					require.NotRegexp(t, `^[筆個頁]`, line)
				}
			}
		}
	}
	require.Equal(t, []string{"@demo-platform/", "query-adapter"}, lines("@demo-platform/query-adapter", 90))
	require.True(t, slices.ContainsFunc(lines("由 very-long-scope/component-name-that-keeps-going 帶入", 150), func(l string) bool { return strings.HasPrefix(l, "由 very-") }))
}
