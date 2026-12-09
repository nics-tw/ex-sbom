// SPDX-License-Identifier: MIT

package pdf

import (
	"ex-sbom/client/cisa"
	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
	"fmt"
	"strconv"
)

func hasComponentEdge(bom ssbom.FormattedSBOM) bool {
	if len(bom.Dependency) == 0 {
		return false
	}
	names := make(map[string]bool, len(bom.Components)+len(bom.ComponentInfo))
	for _, name := range bom.Components {
		names[name] = true
	}
	for name := range bom.ComponentInfo {
		names[name] = true
	}
	// Track up to two distinct inventory origins per intermediary. Two
	// origins are enough to distinguish a real path from a cycle to itself.
	origins := make(map[string][]string)
	type step struct{ node, origin string }
	var pending []step
	for name := range names {
		if name != "" {
			pending = append(pending, step{name, name})
		}
	}
	for len(pending) > 0 {
		current := pending[len(pending)-1]
		pending = pending[:len(pending)-1]
		for _, child := range bom.Dependency[current.node] {
			if child == "" {
				continue
			}
			if names[child] {
				if child != current.origin {
					return true
				}
				continue
			}
			seen := origins[child]
			if len(seen) == 2 || len(seen) == 1 && seen[0] == current.origin {
				continue
			}
			origins[child] = append(seen, current.origin)
			pending = append(pending, step{child, current.origin})
		}
	}
	return false
}

func pdfLevels(bom ssbom.FormattedSBOM) map[string]int {
	if hasComponentEdge(bom) {
		return bom.ComponentToLevel
	}
	return nil
}

type analysisCounts struct {
	findings, affected, missingLicense, missingLEV int
	scopes, affectedScopes                         map[string]int
	cves                                           map[string]bool
	severity                                       [6]int
	epss, lev, indeterminate                       [3]int
}

func (s *analysisCounts) finding(v ssbom.Vuln) {
	s.findings++
	if cisa.IsCVE(v.ID) {
		s.cves[v.ID] = true
	}
	for _, id := range v.CVEIDs {
		if cisa.IsCVE(id) {
			s.cves[id] = true
		}
	}
	s.severity[severity(v.CVSSScore)]++
	epss, hasEPSS := first.ParseProbability(v.EPSS)
	lev, hasLEV := v.VerifiedLEV()
	if !hasLEV {
		s.missingLEV++
	}
	for i, t := range [...]float64{0.1, 0.5, 0.9} {
		if hasEPSS && epss >= t {
			s.epss[i]++
		}
		if hasLEV && lev >= t {
			s.lev[i]++
		} else if hasLEV && v.LEVPartial {
			s.indeterminate[i]++
		}
	}
}

func summarizeComponents(cs []reportComponent) analysisCounts {
	s := analysisCounts{scopes: map[string]int{}, affectedScopes: map[string]int{}, cves: map[string]bool{}}
	for _, c := range cs {
		s.scopes[c.scope]++
		if inventoryLicense(c.sbom.Licences) == "" {
			s.missingLicense++
		}
		if len(c.sbom.Vulns) > 0 {
			s.affected++
			s.affectedScopes[c.scope]++
		}
		for _, v := range c.sbom.Vulns {
			s.finding(v)
		}
	}
	return s
}

func (d *document) reportFields(title, note string, fields [][2]string) {
	rows := make([]reportTableRow, 0, len(fields))
	for _, field := range fields {
		if field[1] == "" {
			field[1] = d.label("Not recorded", "未記錄")
		}
		rows = append(rows, reportTableRow{Cells: []string{field[0], field[1]}})
	}
	d.reportTable(title, note, []float64{d.width * .34, d.width * .66},
		[]string{d.label("Item", "項目"), d.label("Result", "內容")}, rows, -1)
}

func (d *document) analysisSummary(s analysisCounts, total int, source *ssbom.ReportSource, edges bool, kevCount string) {
	relation := d.label(
		"The SBOM lacks usable component-to-component relationships. Direct and transitive dependencies cannot be distinguished.",
		"SBOM 缺少可用的元件間相依資料，無法區分直接與間接相依。",
	)
	if edges {
		relation = fmt.Sprintf(d.label(
			"Direct: %d · Transitive: %d · Unclassified: %d. With findings: %d direct, %d transitive.",
			"直接相依 %d 個、間接相依 %d 個、未分類 %d 個。有弱點紀錄：直接 %d 個、間接 %d 個。",
		), s.scopes["direct"], s.scopes["transitive"], s.scopes["unknown"], s.affectedScopes["direct"], s.affectedScopes["transitive"])
	}
	rows := [][2]string{
		{d.label("Vulnerability query status", "弱點查詢狀態"), d.queryStatus(source.Status, s.findings)},
		{d.label("Components", "元件概況"), fmt.Sprintf(d.label("%d components, %d with vulnerability records", "共 %d 個元件，其中 %d 個有弱點紀錄"), total, s.affected)},
		{d.label("Vulnerability records", "弱點紀錄"), fmt.Sprintf(d.label("%d component-vulnerability records · %d distinct CVEs in stored findings", "%d 筆元件弱點紀錄，含 %d 個可識別的不同 CVE"), s.findings, len(s.cves))},
	}
	if source.Status != ssbom.QueryCompleted {
		rows = append(rows, [2]string{d.label("Coverage", "查詢範圍"), d.label("Counts cover stored findings only. Query coverage is incomplete or not recorded.", "數字僅涵蓋已儲存的弱點紀錄。查詢範圍不完整或未記錄。")})
	}
	if s.findings > 0 || source.Status == ssbom.QueryCompleted {
		rows = append(rows, [][2]string{
			{d.label("Findings with CVSS ≥ 7.0", "CVSS ≥ 7.0 的元件弱點紀錄"), d.urgencyCount(s.severity[4]+s.severity[5], source.Status == ssbom.QueryCompleted)},
			{d.label("Findings with EPSS ≥ 10%", "EPSS ≥ 10% 的元件弱點紀錄"), d.urgencyCount(s.epss[0], source.Status == ssbom.QueryCompleted)},
			{d.label("CVEs listed in CISA KEV", "列入 CISA KEV 的 CVE"), kevCount},
		}...)
	} else {
		rows = append(rows, [2]string{d.label("Risk statistics", "風險統計"), d.label("Unavailable", "未取得")})
	}
	rows = append(rows, [][2]string{
		{d.label("Dependency information", "相依關係"), relation},
		{d.label("License data", "授權資料"), fmt.Sprintf(d.label("%d components without reported license information", "%d 個元件未提供授權資訊"), s.missingLicense)},
	}...)
	d.reportFields(d.label("Analysis summary", "分析摘要"), d.label(
		"A finding shared by multiple components is counted for each component. Threshold counts use recorded scores.",
		"同一弱點涉及多個元件時，按元件分別計入。門檻統計以已取得的分數為準。",
	), rows)
}

func (d *document) riskStatistics(s analysisCounts, source *ssbom.ReportSource) {
	if source.Status != ssbom.QueryCompleted && s.findings == 0 {
		return
	}
	d.reportFields(d.label("Risk indicator statistics", "風險指標統計"),
		d.label("Counts refer to stored component-vulnerability records.", "統計以已儲存的元件弱點紀錄為單位。"), [][2]string{
			{d.label("CVSS distribution", "CVSS 嚴重性分布"), fmt.Sprintf(d.label(
				"Critical: %d · High: %d · Medium: %d · Low: %d · None: %d · Unavailable: %d",
				"極高 %d 筆、高 %d 筆、中 %d 筆、低 %d 筆、無 %d 筆、未提供 %d 筆",
			), s.severity[5], s.severity[4], s.severity[3], s.severity[2], s.severity[1], s.severity[0])},
			{"EPSS ≥ 10%", d.urgencyCount(s.epss[0], source.Status == ssbom.QueryCompleted)},
			{"EPSS ≥ 50%", d.urgencyCount(s.epss[1], source.Status == ssbom.QueryCompleted)},
			{"EPSS ≥ 90%", d.urgencyCount(s.epss[2], source.Status == ssbom.QueryCompleted)},
		})
	d.levThresholds(s, source)
}

func (d *document) levThresholds(s analysisCounts, source *ssbom.ReportSource) {
	if source.LEVDisabled() {
		d.field("LEV", d.label("Disabled at scan time", "掃描時未啟用"))
		return
	}
	rows := make([]reportTableRow, 0, 3)
	for i, t := range [...]string{"10%", "50%", "90%"} {
		rows = append(rows, reportTableRow{Cells: []string{t, strconv.Itoa(s.lev[i]), strconv.Itoa(s.indeterminate[i])}})
	}
	d.reportTable(d.label("LEV thresholds", "LEV 門檻統計"), "", []float64{d.width * .2, d.width * .3, d.width * .5}, []string{d.label("Threshold", "門檻"), d.label("Confirmed at or above", "確認達標"), d.label("Inconclusive lower bound", "僅憑下限無法判定")}, rows, -1)
	if s.missingLEV > 0 {
		d.field(d.label("LEV unavailable or unverified", "LEV 未取得或未驗證"), strconv.Itoa(s.missingLEV))
	}
}
