// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"bytes"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	ssbom "ex-sbom/internal/service/sbom"
	"github.com/jung-kurt/gofpdf"
	"github.com/stretchr/testify/require"
)

func layoutDoc(t *testing.T) *document {
	t.Helper()
	font, err := loadFont()
	require.NoError(t, err)
	pdf := gofpdf.New("P", "mm", "A4", "")
	pdf.AddUTF8FontFromBytes(reportFont, "", font.bytes)
	pdf.AddPage()
	pdf.SetFont(reportFont, "", 9)
	return &document{Fpdf: pdf, font: font.parsed, glyphs: map[rune]bool{}, width: 176, bottom: 278, language: TraditionalChinese}
}

func TestWrapReportColumns(t *testing.T) {
	d := layoutDoc(t)
	for _, tc := range []struct {
		text  string
		width float64
	}{
		{d.remediationOrderNote(), d.width},
		{"驗測後複掃（預計涵蓋 4/4 筆）", 22},
		{"CVE-2026-144291", 29},
	} {
		lines := d.wrap(tc.text, tc.width)
		for i, l := range lines {
			s := strings.TrimSpace(l.display)
			require.LessOrEqual(t, d.GetStringWidth(l.display), tc.width)
			require.False(t, strings.HasPrefix(s, "）") || strings.HasSuffix(s, "（"), "%q", s)
			if tc.width == d.width && i != len(lines)-1 {
				require.GreaterOrEqual(t, utf8.RuneCountInString(s), 5)
			}
			require.NotEqual(t, "4.0", s)
		}
		if tc.text == "CVE-2026-144291" {
			require.Len(t, lines, 1)
			t.Logf("CVE width %.2f mm", d.GetStringWidth(tc.text))
		}
	}
}

func TestPDFInventoryMetadataAndBookmarks(t *testing.T) {
	generated := time.Date(2026, 12, 8, 1, 23, 12, 0, time.UTC)
	var b bytes.Buffer
	require.NoError(t, Generate(&b, Report{GeneratedAt: generated, SBOM: ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"r1": {Name: "pkg", Version: "1", Licences: "MIT"}, "r2": {Name: "pkg", Version: "1", Licences: "NOASSERTION"},
	}}}))
	pattern := regexp.MustCompile(`/(?:CreationDate|ModDate) \(D:([0-9]+)\)`)
	dates := pattern.FindAllSubmatch(b.Bytes(), -1)
	require.Len(t, dates, 2)
	for _, date := range dates {
		require.Equal(t, generated.Format("20060102150405"), string(date[1]))
	}
	require.Contains(t, b.String(), "/Outlines")
}

func TestInventoryCoalescesWithoutDroppingDistinctScopeLicenseAndCounts(t *testing.T) {
	d := layoutDoc(t)
	d.language = English
	rows := d.inventoryRows([]reportComponent{
		{key: "internal-1", scope: "direct", sbom: ssbom.Component{Name: "lib-a", Version: "1.0", Licences: "MIT", Vulns: []ssbom.Vuln{{}, {}}}},
		{key: "internal-2", scope: "transitive", sbom: ssbom.Component{Name: "lib-a", Version: "1.0", Licences: "NOASSERTION", Vulns: []ssbom.Vuln{{}}}},
		{key: "internal-3", scope: "direct", sbom: ssbom.Component{Name: "lib-a", Version: "2.0", Licences: "MIT"}},
	})
	require.Len(t, rows, 2)
	require.Equal(t, "lib-a ×2", rows[0].Cells[0])
	require.Equal(t, "1.0", rows[0].Cells[1])
	for _, value := range []string{"Direct", "Transitive"} {
		require.Contains(t, rows[0].Cells[2], value)
	}
	for _, value := range []string{"MIT", "Not provided"} {
		require.Contains(t, rows[0].Cells[3], value)
	}
	require.Equal(t, "3", rows[0].Cells[4])
	require.Equal(t, []string{"lib-a", "2.0", "Direct", "MIT", "0"}, rows[1].Cells)
}

func TestMoveSectionHeadingAndFirstContentToSamePage(t *testing.T) {
	d := layoutDoc(t)
	d.SetY(d.bottom - 2*lineHeight)
	d.sectionWithContent("Report section", 3*lineHeight)
	require.Equal(t, 2, d.PageNo())
	d.write("First content line", lineHeight)
	require.Equal(t, 2, d.PageNo())
	d.AddPage()
	d.sectionHeading("Report section")
	var buf bytes.Buffer
	require.NoError(t, d.Output(&buf))
	require.Equal(t, 1, bytes.Count(buf.Bytes(), []byte("/Dest [")))
}

func TestOversizedRemediationRowRepeatsPriorityOnContinuation(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify continued rows")
	}
	d := layoutDoc(t)
	d.language = English
	d.reportTable("Order", "", []float64{28, d.width - 28}, []string{"Priority", "Component"},
		[]reportTableRow{{Cells: []string{"1\nUpdate immediately", strings.Repeat("Long label\n", 75)}, Priority: ssbom.RemediationUrgent}}, 0)
	var out bytes.Buffer
	require.NoError(t, d.Output(&out))
	cmd := exec.Command(extract, "-f", "2", "-l", "2", "-layout", "-", "-")
	cmd.Stdin = &out
	page, err := cmd.Output()
	require.NoError(t, err)
	require.Contains(t, string(page), "Order 1 (continued) · Update immediately")
}
