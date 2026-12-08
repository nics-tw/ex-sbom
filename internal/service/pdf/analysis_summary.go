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
	recent                                         bool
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
	if hasLEV && v.LEVMethod == first.RecentLEVMethod {
		s.recent = true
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

func (d *document) analysisSummary(cs []reportComponent, source *ssbom.ReportSource, edges bool) {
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
	d.section(d.label("Analysis summary", "分析摘要"))
	d.field(d.label("Vulnerability query status", "弱點查詢狀態"), d.queryStatus(source.Status, s.findings))
	d.field(d.label("Components", "元件數"), strconv.Itoa(len(cs)))
	relation := d.label("Provided", "已提供")
	if !edges {
		relation = d.label("No component-to-component dependencies provided; direct and transitive dependencies cannot be distinguished.", "SBOM 未提供元件間相依關係，無法區分直接與間接。")
	}
	d.field(d.label("Dependency information", "相依關係"), relation)
	d.field(d.label("Direct / Transitive / Unclassified", "直接／間接／未分類"), fmt.Sprintf("%d / %d / %d", s.scopes["direct"], s.scopes["transitive"], s.scopes["unknown"]))
	d.field(d.label("Components without a reported license", "未提供授權的元件數"), strconv.Itoa(s.missingLicense))
	d.field(d.label("Components with findings", "有弱點紀錄的元件數"), strconv.Itoa(s.affected))
	d.field(d.label("Direct / transitive components with findings", "有弱點紀錄的直接／間接元件"), fmt.Sprintf("%d / %d", s.affectedScopes["direct"], s.affectedScopes["transitive"]))
	d.field(d.label("Component-vulnerability findings", "元件弱點紀錄數"), strconv.Itoa(s.findings))
	d.field(d.label("Distinct CVEs identified in stored findings", "已儲存紀錄中可識別的不重複 CVE 數"), strconv.Itoa(len(s.cves)))
	if source.Status != ssbom.QueryCompleted {
		d.field(d.label("Coverage", "資料涵蓋情形"), d.label("Counts cover stored findings only. Complete the vulnerability query and verify coverage before deferring work.", "件數僅涵蓋已儲存的紀錄。請補查弱點並核對涵蓋範圍，再決定哪些項目可以延後。"))
	}
	if source.Status != ssbom.QueryCompleted && s.findings == 0 {
		d.field(d.label("Risk indicators", "風險指標"), d.label("Unavailable until the vulnerability query completes.", "完成弱點查詢後才能判讀。"))
		return
	}
	d.field(d.label("CVSS critical / high / medium / low / none / unavailable", "CVSS 極高／高／中／低／無／未提供"), fmt.Sprintf("%d / %d / %d / %d / %d / %d", s.severity[5], s.severity[4], s.severity[3], s.severity[2], s.severity[1], s.severity[0]))
	d.field("EPSS ≥ 10% / 50% / 90%", fmt.Sprintf("%d / %d / %d", s.epss[0], s.epss[1], s.epss[2]))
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
	note := ""
	if s.indeterminate != [3]int{} {
		note = d.label("When the lower bound falls below a threshold, the actual value may be higher.", "下限低於門檻，實際值可能更高。")
	}
	d.reportTable(d.label("LEV thresholds", "LEV 門檻統計"), note, []float64{d.width * .2, d.width * .3, d.width * .5}, []string{d.label("Threshold", "門檻"), d.label("Confirmed at or above", "確認達標"), d.label("Inconclusive lower bound", "僅憑下限無法判定")}, rows, -1)
	if s.missingLEV > 0 {
		d.field(d.label("LEV unavailable or unverified", "LEV 未取得或未驗證"), strconv.Itoa(s.missingLEV))
	}
	if s.recent {
		d.field(d.label("Interpreting the lower bound", "下限解讀"), d.label("LEV derived from the last 30 days of EPSS history is a lower bound. The combined signal therefore says “at least”. For a longer history, configure EPSS_ARCHIVE_DIR, build the index with ex-sbom lev-index build, and import again. Coverage depends on the available records.", "近期 LEV 僅依最近 30 天 EPSS 資料計算，是下限值，因此綜合利用指標標示「至少」。可設定 EPSS_ARCHIVE_DIR，以 ex-sbom lev-index build 建立索引後重新匯入；能否取得完整值取決於歷史資料涵蓋範圍。"))
	}
}
