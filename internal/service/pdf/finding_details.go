// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"strings"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) findingDetails(name string, v ssbom.Vuln, a ssbom.ComponentAssessment, i int, highestCVSS bool, source *ssbom.ReportSource, descriptions map[[2]string]string) {
	kev, _ := v.KEVEvidence()
	epss, cvss, lev := d.riskIndicatorValues(v, source)
	kevLabel := d.label("Check incomplete", "查核未完成")
	switch kev {
	case ssbom.KEVListed:
		kevLabel = d.label("Listed", "已列入")
	case ssbom.KEVUnlisted:
		kevLabel = d.label("Not listed", "未列入")
	}

	coverage := d.label("No verified version", "尚無可確認的建議版本")
	if a.Upgrade != "" {
		coverage = d.label("Coverage not established", "尚未確認涵蓋")
		if a.CoveredFindings[i] {
			coverage = d.label("Expected to address this finding", "預計可修補")
		} else if a.StillAffectedFindings[i] {
			coverage = d.label("Advisory still lists this version as affected", "公告顯示仍受影響")
		}
	}

	id := cmp.Or(v.ID, d.label("Identifier unavailable", "未取得弱點識別碼"))
	title := id
	if i == a.DriverIndex() {
		title += d.label(" · Used for ranking", "｜用於排序")
	}
	rows := [][2]string{
		{d.label("Fix status", "修補情形"), coverage},
		{d.label("Risk indicators", "風險指標"), "EPSS " + epss + " · CVSS " + cvss + " · LEV " + lev},
		{"CISA KEV", kevLabel},
	}
	if candidates := strings.Trim(strings.Join([]string{v.SuggestFixVersion, v.OtherFixVersions}, ", "), ", "); candidates != "" {
		rows = append(rows, [2]string{d.label("Advisory candidates", "公告候選版本"), candidates})
	}
	d.findingTable(title, id, rows)
	if summary := d.advisoryText(v.Summary); summary != "" {
		d.write(summary, lineHeight)
	}
	scores := d.findingScores(v, source)
	if highestCVSS {
		scores = d.label("Component maximum: ", "元件最高 ") + scores
	}
	d.write(scores, lineHeight)
	d.write(d.rankingSignal(v, v.ExploitationSignal(kev, source), source), lineHeight)
	if len(v.Aliases) > 0 {
		d.field(d.label("Other identifiers", "其他識別碼"), strings.Join(v.Aliases, ", "))
	}
	if v.Published != "" {
		d.field(d.label("Published", "公告日期"), v.Published)
	}
	if link := v.VerifiedAdvisoryURL(); link != "" {
		d.writeAdvisoryLink(link)
	}
	if strings.TrimSpace(v.Details) != "" {
		d.SetTextColor(73, 92, 104)
		key := [2]string{v.ID, v.Details}
		if first, seen := descriptions[key]; seen && v.ID != "" {
			d.write(d.label("See description under ", "說明同前，見 ")+first+" · "+v.ID, lineHeight)
		} else {
			excerpt := strings.Join(strings.Fields(d.advisoryText(v.Details)), " ")
			d.write(excerpt, lineHeight)
			descriptions[key] = name
		}
		d.SetTextColor(24, 37, 42)
	}
}

func (d *document) findingTable(title, id string, rows [][2]string) {
	widths := []float64{d.width * 0.28, d.width * 0.72}
	d.SetFontSize(10.5)
	titleLines := d.wrap(title, d.width)
	d.SetFontSize(9)
	tableLines := make([][][]textLine, 0, len(rows))
	height := len(titleLines)
	for _, row := range rows {
		lines, rowHeight := d.tableLines(row[:], widths)
		tableLines = append(tableLines, lines)
		height += rowHeight
	}
	// A normal block moves as a unit. A block taller than a fresh page
	// starts with its heading and then advances line by line.
	needed := float64(height)*lineHeight + 3
	freshPageSpace := d.bottom - pageContentTop - findingContinuationHeight
	if needed > freshPageSpace {
		firstRow := tableLines[0]
		firstRowHeight := max(len(firstRow[0]), len(firstRow[1]))
		needed = min(float64(len(titleLines)+firstRowHeight)*lineHeight+3, freshPageSpace)
	}
	d.ensureSpace(needed)
	d.Ln(3)
	d.repeatFinding = id
	d.SetFontSize(10.5)
	for _, line := range titleLines {
		d.ensureSpace(lineHeight)
		d.textCell(d.width, lineHeight, line, 1)
	}
	d.SetFontSize(9)
	for i, lines := range tableLines {
		for n := 0; n < max(len(lines[0]), len(lines[1])); n++ {
			d.ensureSpace(lineHeight)
			if i == 0 {
				d.SetFillColor(227, 239, 242)
				d.Rect(margin, d.GetY(), d.width, lineHeight, "F")
			} else {
				d.SetFillColor(238, 242, 243)
				d.Rect(margin, d.GetY(), widths[0], lineHeight, "F")
			}
			d.drawTableLine(lines, widths, n, -1, reportTableRow{})
		}
		d.SetDrawColor(227, 233, 236)
		d.Line(margin, d.GetY(), margin+d.width, d.GetY())
	}
	d.Ln(1)
}

func (d *document) findingScores(v ssbom.Vuln, source *ssbom.ReportSource) string {
	unknown := d.label("Unavailable", "未取得")
	cvss := "CVSS " + cmp.Or(v.CVSSScore, unknown)
	if v.CVSSVersion != "" {
		cvss += " (v" + strings.TrimPrefix(v.CVSSVersion, "v") + ")"
	}
	epssValue := unknown
	if p, ok := first.ParseProbability(v.EPSS); ok {
		epssValue = probabilityPercent(p)
		if v.EPSSPartial {
			epssValue = d.label("at least ", "至少 ") + epssValue + d.label(" (missing alias scores)", "（別名分數未齊）")
		}
	}
	epss := "EPSS " + epssValue
	if v.EPSSCVE != "" && v.EPSSCVE != v.ID {
		epss += " (" + v.EPSSCVE + ")"
	}
	if v.EPSSDate != "" {
		epss += " · " + v.EPSSDate
	}
	lev := d.label("Unavailable or unverified", "未取得或未驗證")
	if source.LEVDisabled() {
		lev = d.label("Disabled at scan time", "掃描時未啟用")
	} else if p, ok := v.VerifiedLEV(); ok {
		lev = probabilityPercent(p)
		if v.LEVPartial {
			lev = d.label("at least ", "至少 ") + lev
		}
		if v.LEVCVE != "" && v.LEVCVE != v.ID {
			lev += " (" + v.LEVCVE + ")"
		}
		method := v.LEVMethod
		if method == first.RecentLEVMethod {
			method = d.label("30-day EPSS history", "近 30 天 EPSS")
		}
		lev += " · " + method
		if v.LEVFirst != "" && v.LEVAsOf != "" {
			lev += " (" + v.LEVFirst + " – " + v.LEVAsOf + ", UTC)"
		}
	}
	return cvss + "  ·  " + epss + "  ·  LEV  |  " + lev
}

func (d *document) writeAdvisoryLink(link string) {
	label := d.label("Open original advisory", "開啟原始公告連結")
	d.ensureSpace(lineHeight)
	d.SetTextColor(20, 76, 88)
	d.LinkString(d.GetX(), d.GetY(), d.GetStringWidth(label)+2, lineHeight, link)
	d.textCell(d.width, lineHeight, textLine{display: label}, 1)
	d.SetTextColor(24, 37, 42)
}
