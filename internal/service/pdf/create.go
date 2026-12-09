// SPDX-License-Identifier: MIT

package pdf

import (
	"bytes"
	"cmp"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf16"

	"ex-sbom/internal/domain"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/jung-kurt/gofpdf"
	"golang.org/x/image/font/sfnt"
)

// Noto Sans TC Regular is a static, BMP instance of the OFL-licensed upstream
// font (google/fonts Git blob 82943579ad39c281212df8f14ac999824694a6ab).
// It was generated with FontTools 4.61.1 at weight 400. The license is adjacent.
//
//go:embed fonts/NotoSansTC-Regular.ttf.gz
var compressedFont []byte

type reportFontData struct {
	bytes  []byte
	parsed *sfnt.Font
}

var loadFont = sync.OnceValues(func() (reportFontData, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressedFont))
	if err != nil {
		return reportFontData{}, err
	}
	defer reader.Close()
	data, err := io.ReadAll(reader)
	if err != nil {
		return reportFontData{}, err
	}
	parsed, err := sfnt.Parse(data)
	return reportFontData{bytes: data, parsed: parsed}, err
})

const (
	pageContentTop     = 22.0
	English            = "en"
	TraditionalChinese = "zh-Hant"
	reportFont         = "Noto Sans TC"
	margin             = 17.0
	lineHeight         = 5.1
)

func Language(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "zh", "zh-tw", "zh-hant":
		return TraditionalChinese
	default:
		return English
	}
}

func FileName(version string, createdAt time.Time) string {
	version = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), strings.ContainsRune(`<>:"/\|?*`, r):
			return '_'
		default:
			return r
		}
	}, version)
	version = strings.Trim(version, " .")
	version = strings.TrimSpace(version)
	runes := []rune(version)
	if len(runes) > 100 {
		version = string(runes[:100])
	}
	if version == "" {
		version = "sbom"
	}
	return fmt.Sprintf("%s_report_%s.pdf", version, createdAt.UTC().Format("20060102_150405"))
}

type Report struct {
	Project     domain.ProjectInfo
	Version     string
	GeneratedAt time.Time
	Language    string
	SBOM        ssbom.FormattedSBOM
}

type reportComponent struct {
	key   string
	sbom  ssbom.Component
	scope string
}

type document struct {
	*gofpdf.Fpdf
	language          string
	font              *sfnt.Font
	fontBuffer        sfnt.Buffer
	glyphs            map[rune]bool
	width, bottom     float64
	repeatComponent   func()
	repeatFinding     string
	usedGlyphFallback bool
}

func Generate(w io.Writer, report Report) error {
	return generateUntagged(w, report)
}

func generateUntagged(w io.Writer, report Report) error {
	font, err := loadFont()
	if err != nil {
		return fmt.Errorf("load report font: %w", err)
	}
	pdf := gofpdf.New("P", "mm", "A4", "")
	width, height := pdf.GetPageSize()
	doc := &document{
		Fpdf: pdf, language: Language(report.Language), font: font.parsed,
		glyphs: make(map[rune]bool), width: width - 2*margin, bottom: height - margin - 2,
	}
	title := doc.label("Software Bill of Materials (SBOM) Analysis Report", "軟體物料清單（SBOM）分析報告")
	pdf.SetMargins(margin, margin, margin)
	pdf.SetAutoPageBreak(false, margin)
	pdf.SetCellMargin(0)
	pdf.AddUTF8FontFromBytes(reportFont, "", font.bytes)
	if err := pdf.Error(); err != nil {
		return fmt.Errorf("register report font: %w", err)
	}
	pdf.SetTitle(title, true)
	pdf.SetCreator("ex-sbom", true)
	pdf.SetCreationDate(report.GeneratedAt)
	pdf.SetModificationDate(report.GeneratedAt)
	pdf.SetHeaderFunc(func() {
		pdf.SetFont(reportFont, "", 8)
		pdf.SetTextColor(73, 92, 104)
		pdf.SetXY(margin, 9)
		pdf.CellFormat(doc.width, 5, "ex-sbom  |  "+doc.label("SBOM analysis", "SBOM 分析"), "", 0, "L", false, 0, "")
		pdf.SetDrawColor(205, 216, 220)
		pdf.Line(margin, 15, width-margin, 15)
		pdf.SetY(pageContentTop)
	})
	pdf.SetFooterFunc(func() {
		pdf.SetDrawColor(205, 216, 220)
		pdf.Line(margin, height-14, width-margin, height-14)
		pdf.SetXY(margin, height-12)
		pdf.SetFont(reportFont, "", 8)
		pdf.SetTextColor(73, 92, 104)
		pdf.CellFormat(doc.width, 5, doc.label("Page ", "頁次 ")+strconv.Itoa(pdf.PageNo()), "", 0, "R", false, 0, "")
	})
	pdf.AddPage()
	// ActualText requires PDF 1.4. Normal, fully opaque blending makes gofpdf
	// emit that version without changing the appearance of the report.
	pdf.SetAlpha(1, "Normal")

	doc.SetTextColor(20, 52, 66)
	doc.SetFont(reportFont, "", 19)
	doc.write(title, 9)
	doc.Ln(5)
	threshold := ssbom.RemediationThreshold
	assessments := report.SBOM.RemediationAssessments(&threshold)
	source := report.SBOM.ReportSource
	if source == nil {
		source = &ssbom.ReportSource{}
	}
	doc.SetFont(reportFont, "", 9)
	doc.SetTextColor(24, 37, 42)
	doc.field(doc.label("Project", "專案"), report.Project.Name)
	doc.field(doc.label("Version", "版本"), report.Version)
	doc.field(doc.label("Source file", "來源檔案"), source.FileName)
	doc.field(doc.label("SBOM specification", "SBOM 規格"), source.Specification)
	doc.field(doc.label("Vulnerability query status", "弱點查詢狀態"), doc.queryStatus(source.Status, len(assessments)))
	if queryTime := recordedUTC(source.QueriedAt); queryTime != "" {
		doc.field(doc.label("Vulnerability query time (UTC)", "弱點查詢時間（UTC）"), queryTime)
	}
	kevCount, kevComplete, evidenceComplete := remediationEvidence(source, report.SBOM.ComponentInfo)
	levels := pdfLevels(report.SBOM)
	groups := doc.remediationGroups(assessments, report.SBOM, levels)
	components := sortedComponents(report.SBOM)
	continuationLink := doc.remediationSummary(groups, assessments, report.SBOM.ComponentInfo, len(components), source, evidenceComplete)
	if continuationLink != 0 {
		doc.remediationContinuation(groups, report.SBOM, levels, continuationLink)
	}

	analysis := summarizeComponents(components)
	doc.analysisSummary(analysis, len(components), source, hasComponentEdge(report.SBOM), doc.urgencyCount(kevCount, kevComplete))
	if len(assessments) != 0 {
		doc.remediationPriorityCounts(assessments, evidenceComplete)
	}
	doc.vulnerabilityDetails(components, groups, levels, source)
	doc.AddPage()
	doc.componentTable(components)
	doc.section(doc.label("Ranking method and data limitations", "排序方法與資料限制"))
	if len(assessments) != 0 {
		doc.field(doc.label("Ranking policy", "排序規則"), doc.remediationPolicy())
		doc.field(doc.label("Repair version policy", "修補版本選擇"), doc.repairVersionPolicy())
		doc.field(doc.label("Exploitation signal calculation", "綜合利用指標算法"), doc.exploitationMethod())
		doc.field(doc.label("Interpreting the lower bound", "下限解讀"), doc.label(
			"“At least” indicates the known lower bound. A lower bound at or above the threshold confirms that it is met. A lower bound below it is inconclusive. Recent LEV uses 30 days of EPSS history. To use a longer history, configure EPSS_ARCHIVE_DIR, build the index with ex-sbom lev-index build, and import again.",
			"「至少」表示已知下限。下限達到門檻，即可判定達標。下限低於門檻時，單靠下限無法判定。近期 LEV 使用近 30 天的 EPSS 資料。若需使用較長的歷史資料，請設定 EPSS_ARCHIVE_DIR、執行 ex-sbom lev-index build 建立索引，再重新匯入。"))
	}
	doc.field(doc.label("Review notes", "查核說明"), doc.reviewNotes())

	doc.riskStatistics(analysis, source)
	doc.reportFields(doc.label("Report sources and verification", "報告來源與查核"), "", [][2]string{
		{doc.label("Project ID", "專案識別碼"), strconv.FormatInt(report.Project.ID, 10)},
		{doc.label("Source file", "來源檔案"), source.FileName},
		{doc.label("Source file SHA-256", "來源檔案 SHA-256"), source.FileSHA256},
		{doc.label("Generated at (UTC)", "產製時間（UTC）"), recordedUTC(&report.GeneratedAt)},
		{doc.label("Vulnerability query time (UTC)", "弱點查詢時間（UTC）"), recordedUTC(source.QueriedAt)},
		{doc.label("CISA KEV catalog version", "CISA KEV 目錄版本"), source.KEVCatalogVersion},
		{doc.label("KEV catalog retrieved at (UTC)", "KEV 目錄取得時間（UTC）"), recordedUTC(source.KEVCheckedAt)},
	})
	if doc.usedGlyphFallback {
		doc.section(doc.label("Text display note", "文字顯示說明"))
		doc.write(doc.label(
			"Some characters are displayed as Unicode code points. The original text is available for search and copy in compatible PDF readers.",
			"部分字元以 Unicode 碼位顯示。支援此功能的 PDF 閱讀器可搜尋及複製原文。"), lineHeight)
	}
	return pdf.Output(w)
}

func recordedUTC(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02 15:04:05")
}

func (d *document) reviewNotes() string {
	return d.label(
		"Confirm deployment and exposure with the operator. Estimates describe what the proposed update may address. After updating, import a new SBOM and compare versions and findings. If the component is absent, the new SBOM does not list it. Confirm the deployed version and scan coverage before closing the item.",
		"請維運單位確認部署版本與曝險情形。預計涵蓋數是依建議版本估算。更新後請匯入新版 SBOM，比對元件版本與弱點紀錄。若新版 SBOM 未列出該元件，請核對部署情形與複掃範圍後再結案。",
	)
}

func sortedComponents(bom ssbom.FormattedSBOM) []reportComponent {
	list := make(map[string]ssbom.Component, len(bom.ComponentInfo))
	for _, key := range bom.Components {
		list[key] = ssbom.Component{Name: key}
	}
	for key, c := range bom.ComponentInfo {
		if c.Name == "" {
			c.Name = key
		}
		list[key] = c
	}
	keys := slices.Sorted(maps.Keys(list))
	result := make([]reportComponent, 0, len(keys))
	levels := pdfLevels(bom)
	for _, key := range keys {
		scope := "unknown"
		if level, ok := levels[key]; ok {
			switch {
			case level == 0:
				scope = "direct"
			case level > 0:
				scope = "transitive"
			}
		}
		result = append(result, reportComponent{key: key, sbom: list[key], scope: scope})
	}
	return result
}

func severity(value string) int {
	score, err := strconv.ParseFloat(value, 64)
	switch {
	case err != nil || math.IsNaN(score) || score < 0 || score > 10:
		return 0
	case score >= 9:
		return 5
	case score >= 7:
		return 4
	case score >= 4:
		return 3
	case score > 0:
		return 2
	default:
		return 1
	}
}

func (d *document) label(en, zh string) string {
	if d.language == TraditionalChinese {
		return zh
	}
	return en
}

func (d *document) queryStatus(status ssbom.QueryStatus, findings int) string {
	switch status {
	case ssbom.QueryCompleted:
		if findings == 0 {
			return d.label("Query completed. No known vulnerabilities found.", "查詢完成，未發現已知弱點")
		}
		return d.label("Query completed. Findings are listed below.", "查詢完成，已列出弱點紀錄")
	case ssbom.QueryPartial:
		return d.label("Query partially completed. Coverage or returned findings could not be fully confirmed.", "查詢部分完成，涵蓋範圍或回傳的弱點紀錄尚未完整確認")
	case ssbom.QueryNotRun:
		return d.label("No vulnerability query was performed.", "未執行弱點查詢")
	case ssbom.QueryFailed:
		return d.label("Vulnerability query failed.", "弱點查詢失敗")
	default:
		return d.label("Query status was not recorded.", "查詢狀態未記錄")
	}
}

func (d *document) section(title string) {
	d.sectionWithContent(title, 3*lineHeight)
}

func (d *document) sectionWithContent(title string, contentHeight float64) {
	d.ensureSpace(4 + 6.5 + contentHeight)
	d.Bookmark(title, 0, -1)
	d.sectionHeading(title)
}

func (d *document) sectionHeading(title string) {
	d.Ln(4)
	d.SetTextColor(20, 76, 88)
	d.SetFont(reportFont, "", 12)
	d.write(title, 6.5)
	d.SetTextColor(24, 37, 42)
	d.SetFont(reportFont, "", 9)
}

func (d *document) field(label, value string) {
	if value == "" {
		value = d.label("Not recorded", "未記錄")
	}
	d.write(label+"  |  "+value, lineHeight)
}

func (d *document) ensureSpace(height float64) {
	if d.GetY()+height <= d.bottom {
		return
	}
	fontSize, _ := d.GetFontSize()
	r, g, b := d.GetTextColor()
	d.AddPage()
	if d.repeatComponent != nil {
		d.repeatComponent()
		if d.repeatFinding != "" {
			d.textCell(d.width, lineHeight, d.boundedLines(d.repeatFinding, d.label(" (continued)", "（續）"), d.width, 1)[0], 1)
		}
	}
	d.SetFontSize(fontSize)
	d.SetTextColor(r, g, b)
}

// Bound repeated context so a continuation always has room for report content.
func (d *document) boundedLines(value, suffix string, width float64, maxLines int) []textLine {
	label := []rune(strings.TrimSpace(value))
	for limit := min(len(label), 140); ; limit-- {
		short := string(label[:limit])
		if limit < len(label) {
			short += "…"
		}
		lines := d.wrap(short+suffix, width)
		if len(lines) <= maxLines || limit == 0 {
			return lines
		}
	}
}

func (d *document) write(value string, height float64) {
	for _, line := range d.wrap(value, d.width) {
		d.ensureSpace(height)
		d.textCell(d.width, height, line, 1)
	}
}

type textLine struct {
	display string
	actual  string
}

func (d *document) textCell(width, height float64, line textLine, newline int) {
	if line.actual != "" {
		// gofpdf can only draw characters in the BMP. PDF ActualText associates
		// the visible substitute with the original Unicode text.
		var encoded strings.Builder
		encoded.WriteString("/Span << /ActualText <FEFF")
		for _, unit := range utf16.Encode([]rune(line.actual)) {
			fmt.Fprintf(&encoded, "%04X", unit)
		}
		encoded.WriteString("> >> BDC")
		d.RawWriteStr(encoded.String())
	}
	d.CellFormat(width, height, line.display, "", newline, "L", false, 0, "")
	if line.actual != "" {
		d.RawWriteStr("EMC")
	}
}

func (d *document) displayCharacter(char rune) textLine {
	if unicode.IsControl(char) || unicode.Is(unicode.Cf, char) {
		return textLine{display: fmt.Sprintf("[U+%04X]", char)}
	}
	supported, checked := d.glyphs[char]
	if !checked {
		index, err := d.font.GlyphIndex(&d.fontBuffer, char)
		supported = err == nil && index != 0 && char <= 0xffff
		d.glyphs[char] = supported
	}
	if supported {
		return textLine{display: string(char)}
	}
	d.usedGlyphFallback = true
	return textLine{display: fmt.Sprintf("[U+%04X]", char), actual: string(char)}
}

func joinTextLine(characters []textLine) textLine {
	var display, actual strings.Builder
	hasFallback := false
	for _, character := range characters {
		display.WriteString(character.display)
		if character.actual == "" {
			actual.WriteString(character.display)
		} else {
			actual.WriteString(character.actual)
			hasFallback = true
		}
	}
	line := textLine{display: strings.TrimRight(display.String(), " ")}
	if hasFallback {
		line.actual = strings.TrimRight(actual.String(), " ")
	}
	return line
}

type reportTableRow struct {
	Cells       []string
	Priority    ssbom.RemediationPriority
	HasUpgrade  bool
	HasFollowUp bool
}

func (d *document) reportTable(title, note string, widths []float64, labels []string, rows []reportTableRow, priorityColumn int) {
	headerLines, headerHeight := d.tableLines(labels, widths)
	firstHeight := 1
	if len(rows) > 0 {
		_, firstHeight = d.tableLines(rows[0].Cells, widths)
	}
	noteHeight := 0.0
	if note != "" {
		noteHeight = float64(len(d.wrap(note, d.width)))*lineHeight + 2
	}
	contentHeight := noteHeight + float64(headerHeight+firstHeight)*lineHeight
	if contentHeight+4+6.5 > d.bottom-pageContentTop {
		contentHeight = noteHeight + float64(headerHeight+1)*lineHeight
	}
	d.sectionWithContent(title, contentHeight)
	if note != "" {
		d.write(note, lineHeight)
		d.Ln(2)
	}
	d.drawTableHeader(headerLines, widths, headerHeight)
	nextPage := func() {
		d.AddPage()
		d.sectionHeading(title)
		d.drawTableHeader(headerLines, widths, headerHeight)
	}
	freshPageY := pageContentTop + 4 + 6.5 + float64(headerHeight)*lineHeight
	for _, row := range rows {
		lines, height := d.tableLines(row.Cells, widths)
		rowHeight := float64(height) * lineHeight
		if d.GetY()+rowHeight > d.bottom && freshPageY+rowHeight <= d.bottom {
			nextPage()
		}
		for n := 0; n < height; n++ {
			if d.GetY()+lineHeight > d.bottom {
				nextPage()
				if priorityColumn >= 0 && n > 0 {
					rank, _, _ := strings.Cut(row.Cells[0], "\n")
					d.setPriorityColor(row.Priority)
					continued := d.label("Order", "順位") + " " + rank + d.label(" (continued)", "（續）")
					if row.Priority != ssbom.RemediationReview {
						continued += " · " + d.remediationPriorityLabel(row.Priority)
					}
					d.write(continued, lineHeight)
					d.setPriorityColor(ssbom.RemediationRoutine)
				}
			}
			d.drawTableLine(lines, widths, n, priorityColumn, row)
		}
		d.SetDrawColor(227, 233, 236)
		d.Line(margin, d.GetY(), margin+d.width, d.GetY())
	}
}

func (d *document) tableLines(values []string, widths []float64) ([][]textLine, int) {
	lines := make([][]textLine, len(values))
	height := 1
	for i, value := range values {
		lines[i] = d.wrap(value, widths[i]-3)
		height = max(height, len(lines[i]))
	}
	return lines, height
}

func (d *document) drawTableHeader(lines [][]textLine, widths []float64, height int) {
	d.SetFont(reportFont, "", 9)
	d.SetTextColor(20, 52, 66)
	d.SetFillColor(227, 239, 242)
	d.Rect(margin, d.GetY(), d.width, float64(height)*lineHeight, "F")
	for n := 0; n < height; n++ {
		d.drawTableLine(lines, widths, n, -1, reportTableRow{})
	}
	d.SetTextColor(24, 37, 42)
}

func (d *document) drawTableLine(columns [][]textLine, widths []float64, n, priorityColumn int, row reportTableRow) {
	for i, lines := range columns {
		var line textLine
		if n < len(lines) {
			line = lines[n]
		}
		if i == priorityColumn && n > 0 {
			d.setPriorityColor(row.Priority)
		}
		if (i == 2 && row.HasUpgrade || i == 3 && row.HasFollowUp) && n < len(lines) {
			d.SetFillColor(238, 242, 243)
			d.Rect(d.GetX(), d.GetY(), widths[i]-2, lineHeight, "F")
		}
		d.textCell(widths[i], lineHeight, line, 0)
		if i == priorityColumn && n > 0 {
			d.setPriorityColor(ssbom.RemediationRoutine)
		}
	}
	d.Ln(lineHeight)
}

// The continuation reserves space for the section heading, component title and
// the component summary header and up to two lines of values.
const findingContinuationHeight = 2*(4+6.5) + 3*lineHeight

func (d *document) componentDetailWidths() []float64 {
	return []float64{d.width * .24, d.width * .18, d.width * .26, d.width * .32}
}

func (d *document) componentDetailLabels() []string {
	return []string{d.label("Component", "元件"), d.label("Current version", "目前版本"),
		d.label("Target version", "建議升級版本"), d.label("Expected fixes", "預計修補")}
}

func (d *document) componentDetailHeader(title string, values []string, continued bool) {
	suffix := ""
	if continued {
		suffix = d.label(" (continued)", "（續）")
	}
	d.Ln(4)
	d.SetTextColor(20, 76, 88)
	d.SetFontSize(12)
	d.textCell(d.width, 6.5, d.boundedLines(title, suffix, d.width, 1)[0], 1)
	d.SetFontSize(9)
	widths := d.componentDetailWidths()
	labels := d.componentDetailLabels()
	header, row := make([][]textLine, len(labels)), make([][]textLine, len(values))
	for i := range labels {
		header[i] = d.boundedLines(labels[i], "", widths[i]-3, 1)
		row[i] = d.boundedLines(values[i], "", widths[i]-3, 2)
	}
	d.drawTableHeader(header, widths, 1)
	d.drawTableLine(row, widths, 0, -1, reportTableRow{})
	d.drawTableLine(row, widths, 1, -1, reportTableRow{})
}

func (d *document) vulnerabilityDetails(components []reportComponent, groups []remediationGroup, levels map[string]int, source *ssbom.ReportSource) {
	byKey := make(map[string]reportComponent, len(components))
	for _, c := range components {
		byKey[c.key] = c
	}
	title := d.label("Vulnerability details", "弱點明細")
	note := d.label(
		"Numbers match the remediation order. CVSS uses the highest valid advisory score, then matching-package vectors or the scanner’s alias-group score when needed. A CVSS version is shown when a vector matches.",
		"編號對應修補順序表。CVSS 採公告中有效的最高分。若公告未提供，依序採用相符套件的向量或掃描器的別名群組分數。有相符向量時才標示 CVSS 版本。",
	)
	d.AddPage()
	d.section(title)
	if len(groups) > 0 {
		d.write(note, lineHeight)
	}
	var count int
	descriptions := make(map[[2]string]string)
	for rank, group := range groups {
		component := byKey[group.Key]
		assessment := group.ComponentAssessment
		isGo := ssbom.IsGoComponent(source, component.key, component.sbom)
		name := fmt.Sprintf("%d. %s", rank+1, group.title)
		maxScore, maxIndex := -1.0, -1
		for i, finding := range component.sbom.Vulns {
			if score, err := strconv.ParseFloat(finding.CVSSScore, 64); err == nil && score > maxScore && score >= 0 && score <= 10 {
				maxScore, maxIndex = score, i
			}
		}
		if rank > 0 {
			d.AddPage()
			d.sectionHeading(title)
		}
		target := cmp.Or(assessment.Upgrade, d.label("No verified version", "尚無可確認的建議版本"))
		expected := d.label("Coverage unverified", "尚未確認")
		actions := d.remediationActions(group, component.sbom, levels[group.Key])
		if assessment.Upgrade != "" {
			expected = actions[0]
		}
		identity := assessment.Package
		if identity != "" {
			identity = assessment.Ecosystem + " · " + identity
		} else {
			identity = cmp.Or(group.Name, d.label("Unnamed component", "未具名元件"))
		}
		values := []string{identity, cmp.Or(assessment.Version, d.label("Not recorded", "未記錄")), target, expected}
		d.repeatComponent = func() {
			d.sectionHeading(title)
			d.componentDetailHeader(name, values, true)
		}
		d.componentDetailHeader(name, values, false)
		// Keep full imported values in the body if they outgrow the compact header.
		d.SetFontSize(12)
		longTitle := len(d.wrap(name, d.width)) > 1 || len([]rune(name)) > 140
		d.SetFontSize(9)
		if longTitle {
			d.field(d.label("Component", "元件"), name)
		}
		widths, labels := d.componentDetailWidths(), d.componentDetailLabels()
		for i, value := range values {
			if len(d.wrap(value, widths[i]-3)) > 2 || len([]rune(value)) > 140 {
				d.field(labels[i], value)
			}
		}
		if assessment.Upgrade != "" {
			actions = actions[1:]
		}
		for _, action := range actions {
			d.write(action, lineHeight)
		}
		d.setPriorityColor(assessment.Driver.Priority)
		d.field(d.label("Component priority", "元件處理等級"), d.remediationPriorityLabel(assessment.Driver.Priority))
		d.setPriorityColor(ssbom.RemediationRoutine)
		if assessment.KEVVersionPending {
			d.field(d.label("Fix coverage", "修補涵蓋範圍"), d.pendingRemediationCoverage())
		}
		if len(assessment.KEVCVEs) > 0 {
			d.field(d.label("Listed by CISA KEV", "列入 CISA KEV"), strings.Join(assessment.KEVCVEs, ", "))
			var covered []string
			for _, id := range assessment.UrgentCVEs {
				if !slices.Contains(assessment.ResidualUrgentCVEs, id) {
					covered = append(covered, id)
				}
			}
			if len(covered) > 0 && assessment.Upgrade != "" {
				d.field(d.label("KEV findings expected to be addressed", "預計涵蓋的 KEV 弱點"), strings.Join(covered, ", "))
			}
			if len(assessment.ResidualUrgentCVEs) > 0 {
				d.field(d.label("KEV findings without confirmed coverage", "未確認涵蓋的 KEV 弱點"), strings.Join(assessment.ResidualUrgentCVEs, ", "))
			}
		}
		for i, vulnerability := range component.sbom.Vulns {
			if isGo {
				vulnerability = vulnerability.GoAdvisoryDisplay()
			}
			count++
			d.findingDetails(name, vulnerability, assessment, i, i == maxIndex, source, descriptions)
			d.repeatFinding = ""
		}
		d.repeatComponent = nil
	}
	if count == 0 {
		d.write(d.label("No vulnerability records stored for this version.", "此版本未儲存弱點紀錄"), lineHeight)
	}
}
