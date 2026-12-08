// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"strings"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) findingDetails(name, rank string, v ssbom.Vuln, a ssbom.ComponentAssessment, i int, highestCVSS bool, source *ssbom.ReportSource, descriptions map[[2]string]string) {
	heading := rank + "  ·  " + v.ID
	d.ensureSpace(float64(len(d.wrap(v.ID, d.width))+3) * lineHeight)
	d.Ln(2)
	d.SetFontSize(10.5)
	d.write(v.ID, lineHeight)
	d.SetFontSize(9)
	d.repeatContext = heading
	if a.Upgrade != "" {
		coverage := d.label("Coverage not established", "尚未確認涵蓋")
		if a.CoveredFindings[i] {
			coverage = d.label("Expected to address this finding", "預計可處理此弱點")
		} else if a.StillAffectedFindings[i] {
			coverage = d.label("Advisory still lists this version as affected", "公告顯示此版本仍受影響")
		}
		d.field(d.label("Coverage of proposed upgrade", "建議升級的涵蓋情形"), a.Upgrade+" · "+coverage)
	} else {
		d.field(d.label("Proposed upgrade", "建議升級版本"), d.label("No verified version", "尚無可確認版本"))
	}
	if summary := d.advisoryText(v.Summary); summary != "" {
		d.write(summary, lineHeight)
	}
	scores := d.findingScores(v, source)
	if highestCVSS {
		scores = d.label("Component maximum: ", "元件最高 ") + scores
	}
	if i == a.DriverIndex() {
		d.write(d.label("Finding used for ranking", "此弱點用於排序"), lineHeight)
	}
	d.write(scores, lineHeight)
	kev, _ := v.KEVEvidence()
	d.write(d.rankingSignal(v, v.ExploitationSignal(kev, source), source), lineHeight)
	var fixes []string
	if v.SuggestFixVersion != "" {
		fixes = append(fixes, d.label("Advisory candidates for this finding", "此弱點的公告修補候選")+"  |  "+v.SuggestFixVersion)
	}
	if v.OtherFixVersions != "" {
		fixes = append(fixes, d.label("Other advisory candidates", "其他公告候選版本")+"  |  "+v.OtherFixVersions)
	}
	if len(fixes) > 0 {
		d.write(strings.Join(fixes, "    ·    "), lineHeight)
	}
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
