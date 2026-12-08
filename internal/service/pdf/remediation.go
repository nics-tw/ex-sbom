// SPDX-License-Identifier: MIT

package pdf

import (
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"ex-sbom/client/cisa"
	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
)

// remediationMetrics shows component and CVE counts separately. The count
// follows its label in the document's text order.
func (d *document) remediationMetrics(urgent, kev string) {
	const gap, padding, height = 4.0, 2.0, 11.0
	d.ensureSpace(height + 2)
	width := (d.width - gap) / 2
	y := d.GetY()
	for i, metric := range []struct {
		label string
		count string
	}{
		{d.label("Components to update immediately", "需立即更新的元件"), urgent},
		{d.label("CVEs listed in CISA KEV", "列入 CISA KEV 的弱點"), kev},
	} {
		x := margin + float64(i)*(width+gap)
		d.SetFillColor(238, 242, 243)
		d.Rect(x, y, width, height, "F")
		d.SetFont(reportFont, "", 9)
		d.SetXY(x+padding, y+padding)
		d.CellFormat(width-2*padding, 6, metric.label, "", 0, "L", false, 0, "")
		d.SetFont(reportFont, "", 11)
		d.SetXY(x+padding, y+padding)
		d.CellFormat(width-2*padding, 6, metric.count, "", 0, "R", false, 0, "")
	}
	d.SetFont(reportFont, "", 9)
	d.SetXY(margin, y+height+2)
}

// remediationCardField keeps labels and values aligned in the first action.
// A very long row can use the normal page-aware writer.
func (d *document) remediationCardField(label, value string) {
	const padding, labelWidth = 5.0, 57.0
	if value == "" {
		value = d.label("Not recorded", "未記錄")
	}
	labels := d.wrap(label, labelWidth-3)
	values := d.wrap(value, d.width-labelWidth-2*padding-2)
	height := float64(max(len(labels), len(values))) * lineHeight
	if d.GetY()+height+3 > d.bottom {
		d.field(label, value)
		return
	}
	y := d.GetY()
	for i, line := range labels {
		d.SetXY(margin+padding, y+float64(i)*lineHeight)
		d.textCell(labelWidth, lineHeight, line, 0)
	}
	for i, line := range values {
		d.SetXY(margin+padding+labelWidth, y+float64(i)*lineHeight)
		d.textCell(d.width-labelWidth-2*padding, lineHeight, line, 0)
	}
	d.SetXY(margin, y+height+1)
}

func remediationEvidence(source *ssbom.ReportSource, components map[string]ssbom.Component) (kevCount int, kevComplete, urgencyComplete bool) {
	kevComplete = source.Status == ssbom.QueryCompleted
	versionKnown := true
	listed := make(map[string]struct{})
	for _, component := range components {
		for _, finding := range component.Vulns {
			if len(finding.CVEIDs) == 0 {
				if cisa.IsCVE(finding.ID) {
					kevComplete = false
				}
				continue
			}
			kev, ids := finding.KEVEvidence()
			if source.KEVCheckedAt == nil || (kev != ssbom.KEVListed && kev != ssbom.KEVUnlisted) {
				kevComplete = false
			}
			if kev != ssbom.KEVListed {
				continue
			}
			for _, id := range ids {
				listed[id] = struct{}{}
			}
			versionKnown = versionKnown && component.ConfirmedInstalledVersion() != ""
		}
	}
	return len(listed), kevComplete, kevComplete && versionKnown
}

func (d *document) urgencyCount(count int, evidenceComplete bool) string {
	value := strconv.Itoa(count)
	if evidenceComplete {
		return value
	}
	if count == 0 {
		return d.label("Unknown", "資料不足")
	}
	return d.label("At least ", "至少 ") + value
}

func (d *document) pendingRemediationCoverage() string {
	return d.label("Coverage unverified. Test and rescan.", "驗測並複掃後確認修補範圍。")
}

func (d *document) remediationSummary(groups []remediationGroup, entries []ssbom.ComponentAssessment, components map[string]ssbom.Component, total int, levels map[string]int, source *ssbom.ReportSource, kevCount string, evidenceComplete bool) int {
	d.section(d.label("Remediation summary", "修補摘要"))
	if len(entries) == 0 {
		if source.Status == ssbom.QueryCompleted {
			d.remediationCounts(entries, components, total, 0, kevCount, evidenceComplete)
			d.write(d.label("No remediation items for this query. See Component inventory for the packages in scope.",
				"本次無修補項目。元件與版本請見「元件清單」。"), lineHeight)
		} else {
			d.write(d.label("No remediation order established yet. Verify query coverage before deferring work.",
				"目前無法判定修補順序。請先核對弱點查詢範圍，再決定是否延後處理。"), lineHeight)
		}
		return 0
	}
	if !evidenceComplete {
		d.write(d.label("Evidence incomplete. Check KEV coverage before deferring work.", "資料不完整；延後修補前，請核對 KEV 涵蓋範圍。"), lineHeight)
	}
	d.remediationCounts(entries, components, total, len(groups[0].keys), kevCount, evidenceComplete)
	link := d.AddLink()
	for _, line := range d.wrap(d.label("View remediation order", "查看修補順序表"), d.width) {
		d.ensureSpace(lineHeight)
		d.SetTextColor(20, 76, 88)
		d.Link(d.GetX(), d.GetY(), d.GetStringWidth(line.display), lineHeight, link)
		d.textCell(d.width, lineHeight, line, 1)
	}
	d.section(d.label("First remediation task", "第一項修補工作"))
	d.remediationEntry(1, groups[0], levels, source, evidenceComplete, components)
	return link
}

func (d *document) remediationCounts(entries []ssbom.ComponentAssessment, components map[string]ssbom.Component, total, firstGroupSize int, kevCount string, complete bool) {
	counts := make(map[ssbom.RemediationPriority]int)
	high, pending := 0, 0
	for _, entry := range entries {
		counts[entry.Driver.Priority]++
		if entry.NeedsReview > 0 {
			pending++
		}
		for _, v := range components[entry.Key].Vulns {
			if severity(v.CVSSScore) >= 4 {
				high++
			}
		}
	}
	urgent := counts[ssbom.RemediationUrgent]
	d.remediationMetrics(d.urgencyCount(urgent, complete), kevCount)
	d.summaryCountField(d.label("Components with findings / total", "有弱點紀錄的元件實例／全部實例"), fmt.Sprintf("%d / %d", len(entries), total))
	d.summaryCountField(d.label("Findings with CVSS ≥ 7.0", "CVSS ≥ 7.0 的元件弱點紀錄"), strconv.Itoa(high))
	if !complete {
		d.write(d.label("Assigned priorities for recorded findings", "目前紀錄的分級件數"), lineHeight)
	}
	d.priorityCounts(counts)
	if pending > 0 {
		d.field(d.label("Components with findings needing more data", "含需補齊資料弱點的元件"), strconv.Itoa(pending))
	}
	if additional := urgent - firstGroupSize; additional > 0 {
		d.field(d.label("Additional components to update immediately", "另有需立即更新的元件"), d.urgencyCount(additional, complete))
	}
}

func (d *document) summaryCountField(label, value string) {
	d.ensureSpace(lineHeight)
	d.SetX(margin)
	d.CellFormat(d.width*0.75, lineHeight, label, "", 0, "L", false, 0, "")
	d.CellFormat(d.width*0.25, lineHeight, value, "", 1, "R", false, 0, "")

}

// Show the assigned priorities of recorded findings, including empty tiers.
func (d *document) priorityCounts(counts map[ssbom.RemediationPriority]int) {
	d.ensureSpace(3 * lineHeight)
	d.SetFont(reportFont, "", 8)
	width := d.width / 5
	y := d.GetY()
	height := 0.0
	for priority := ssbom.RemediationUrgent; priority >= ssbom.RemediationRoutine; priority-- {
		x := margin + float64(ssbom.RemediationUrgent-priority)*width
		lines := d.wrap(d.remediationPriorityLabel(priority), width-2)
		height = max(height, float64(len(lines))*4)
		for i, line := range lines {
			d.SetXY(x+1, y+float64(i)*4)
			d.textCell(width-2, 4, line, 0)
		}
	}
	for priority := ssbom.RemediationUrgent; priority >= ssbom.RemediationRoutine; priority-- {
		x := margin + float64(ssbom.RemediationUrgent-priority)*width
		d.SetXY(x, y+height)
		d.CellFormat(width-1, 4.5, strconv.Itoa(counts[priority]), "", 0, "R", false, 0, "")
	}
	d.SetXY(margin, y+height+5)
	d.SetFont(reportFont, "", 9)
}

func (d *document) remediationContinuation(groups []remediationGroup, bom ssbom.FormattedSBOM, levels map[string]int, link int, evidenceComplete bool) {
	d.AddPage()
	d.SetLink(link, d.GetY(), d.PageNo())
	d.reportTable(d.label("Remediation order", "修補順序表"),
		d.remediationOrderNote(), []float64{28, d.width - 126, 25, 37, 36},
		d.remediationHeaders(), d.remediationRows(groups, bom), 0)
	if len(groups) > 1 {
		d.sectionWithContent(d.label("Remediation priorities (continued)", "修補處理順序（續）"), 5*lineHeight)
		d.write(d.defaultUpgradeAction(), lineHeight)
	}
	for i := 1; i < len(groups); i++ {
		d.remediationEntry(i+1, groups[i], levels, bom.ReportSource, evidenceComplete, bom.ComponentInfo)
	}
}

func (d *document) remediationOrderNote() string {
	return d.label(
		"Each row shows the finding that determined its order. Severity uses CVSS. Ranking uses the higher of EPSS and LEV and accounts for CISA KEV. Test the recommended version, then rescan with an updated SBOM.",
		"各列顯示決定順位的弱點。嚴重度採 CVSS，利用指標取 EPSS 與 LEV 的較高值，另參考 CISA KEV 收錄狀態。請先測試建議版本，更新後以新版 SBOM 複掃。",
	)
}

func (d *document) remediationHeaders() []string {
	return []string{
		d.label("Order and priority", "順位與等級"), d.label("Component and current version", "元件與目前版本"),
		d.label("Target version", "建議升級版本"), d.label("Expected fixes", "預計修補"),
		d.label("Ranking factors", "排序依據"),
	}
}

func (d *document) remediationRows(entries []remediationGroup, bom ssbom.FormattedSBOM) []reportTableRow {
	rows := make([]reportTableRow, 0, len(entries))
	for i, entry := range entries {
		component := bom.ComponentInfo[entry.Key]
		version, coverage := entry.Upgrade, ""
		instances := max(len(entry.keys), 1)
		if version == "" {
			version = "—"
			coverage = d.fixAction(entry, component)
		} else if entry.Covered == len(component.Vulns) {
			count := entry.Covered * instances
			coverage = fmt.Sprintf(d.label("All %d findings", "全部 %d 筆"), count)
			if count == 1 {
				coverage = d.label("1 of 1 finding", "全部 1 筆")
			}
		} else {
			coverage = fmt.Sprintf(d.label("%d expected fixes\n%d to follow up", "可確認修補 %d 筆\n另有 %d 筆需追蹤"),
				entry.Covered*instances, (len(component.Vulns)-entry.Covered)*instances)
		}
		rows = append(rows, reportTableRow{
			Cells: []string{fmt.Sprintf("%d\n%s", i+1, d.remediationPriorityLabel(entry.Driver.Priority)),
				entry.title, version, coverage, d.rankingFactors(entry.Driver, bom.ReportSource)},
			Urgent: entry.Driver.Priority == ssbom.RemediationUrgent,
		})
	}
	return rows
}

func (d *document) rankingFactors(driver ssbom.FindingAssessment, source *ssbom.ReportSource) string {
	v := driver.Finding
	unknown := d.label("Unavailable", "未取得")
	probability := func(value float64, partial bool) string {
		pct := probabilityPercent(value)
		if partial {
			return d.label("at least ", "至少 ") + pct
		}
		return pct
	}
	epss, cvss, lev := unknown, unknown, unknown
	if p, ok := first.ParseProbability(v.EPSS); ok {
		epss = probability(p, v.EPSSPartial)
	}
	if level := severity(v.CVSSScore); level > 0 {
		bands := []string{"", d.label("None", "無"), d.label("Low", "低"), d.label("Medium", "中"), d.label("High", "高"), d.label("Critical", "極高")}
		cvss = d.label(v.CVSSScore+" ("+bands[level]+")", v.CVSSScore+"（"+bands[level]+"）")
	}
	if source.LEVDisabled() {
		lev = d.label("Disabled", "未啟用")
	} else if p, ok := v.VerifiedLEV(); ok {
		lev = probability(p, v.LEVPartial)
	}
	var lines []string
	switch status, _ := v.KEVEvidence(); status {
	case ssbom.KEVListed:
		lines = append(lines, d.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）"))
	case ssbom.KEVUnknown:
		lines = append(lines, d.label("KEV data incomplete", "KEV 資料不完整"))
	}
	sep := d.label(": ", "：")
	return strings.Join(append(lines, "EPSS"+sep+epss, "CVSS"+sep+cvss, "LEV"+sep+lev), "\n")
}

func (d *document) remediationPriorityLabel(priority ssbom.RemediationPriority) string {
	switch priority {
	case ssbom.RemediationUrgent:
		return d.label("Update immediately", "立即更新")
	case ssbom.RemediationElevated:
		return d.label("Prioritize remediation", "優先安排修補")
	case ssbom.RemediationAttention:
		return d.label("Schedule remediation", "排程處理")
	case ssbom.RemediationRoutine:
		return d.label("Include in routine maintenance", "納入例行維護")
	default:
		return d.label("Complete missing information", "補齊資料")
	}
}

func (d *document) remediationKEVList(ids []string, homepage bool) string {
	const homepageLimit = 4
	if !homepage || len(ids) <= homepageLimit {
		return strings.Join(ids, ", ")
	}
	return strings.Join(ids[:homepageLimit], ", ") + fmt.Sprintf(
		d.label(" · %d more in vulnerability details", "，另有 %d 筆見弱點明細"),
		len(ids)-homepageLimit,
	)
}

func (d *document) remediationEntry(rank int, entry remediationGroup, levels map[string]int, source *ssbom.ReportSource, complete bool, components map[string]ssbom.Component) {
	d.ensureSpace(3 * lineHeight)
	homepage := rank == 1
	field := d.field
	cardPage, cardTop := d.PageNo(), d.GetY()
	if homepage {
		field = d.remediationCardField
		d.Ln(3)
	}
	d.remediationTitle(rank, entry, homepage)
	if homepage || entry.Upgrade == "" || len(entry.KEVCVEs) > 0 {
		d.remediationTarget(entry, homepage, field)
	}
	if entry.KEVVersionPending && !homepage {
		field(d.label("Fix coverage", "修補涵蓋範圍"), d.pendingRemediationCoverage())
	}
	action := d.fixAction(entry, components[entry.Key])
	if homepage && entry.Upgrade != "" {
		action += d.label(", then rescan the updated SBOM.", "，再以新版 SBOM 複掃。")
	}
	if levels[entry.Key] > 0 {
		action += d.label(" Identify the parent dependency and check its upgrade or lockfile.", " 確認上游相依元件，檢查其升級方式或鎖定檔。")
	}
	if homepage && entry.Driver.Priority == ssbom.RemediationUrgent {
		action = d.label("Confirm actual deployment and exposure. ", "確認實際部署與曝險。") + action
	}
	if homepage || entry.Upgrade == "" || levels[entry.Key] > 0 {
		field(d.label("Next action", "下一步"), action)
	}
	if entry.Package != "" && (homepage || entry.Package != entry.Name || entry.distinguish) {
		field(d.label("Package identity", "套件識別"), entry.Ecosystem+" · "+entry.Package)
	}
	if homepage {
		field(d.label("Why this priority?", "為什麼優先"), d.rankingBasis(entry.Driver, source, true))
	}
	if len(entry.KEVCVEs) > 0 {
		field(d.label("Listed by CISA KEV", "列入 CISA KEV"), d.remediationKEVList(entry.KEVCVEs, homepage))
	}
	if homepage {
		d.remediationCheckpoint(entry, cardPage, cardTop)
	}
	d.remediationProgress(entry, homepage, complete)
}

func (d *document) remediationTitle(rank int, entry remediationGroup, homepage bool) {
	label := d.remediationPriorityLabel(entry.Driver.Priority)
	switch entry.Driver.Priority {
	case ssbom.RemediationUrgent:
		d.SetTextColor(128, 26, 36)
	case ssbom.RemediationElevated:
		d.SetTextColor(117, 71, 0)
	}
	if homepage {
		d.SetFont(reportFont, "", 11)
	}
	title := entry.title
	if homepage {
		const padding = 5.0
		lines := d.wrap(fmt.Sprintf("%d. %s | %s", rank, label, title), d.width-2*padding)
		if len(lines) > 2 {
			lines = append(lines[:2], d.wrap(d.label("Full name in remediation order", "完整名稱請見修補順序表"), d.width-2*padding)...)
		}
		for _, line := range lines {
			d.ensureSpace(lineHeight)
			d.SetX(margin + padding)
			d.textCell(d.width-2*padding, lineHeight, line, 1)
		}
		d.Ln(2)
	} else {
		d.field(fmt.Sprintf("%d. %s", rank, label), title)
	}
	d.SetFont(reportFont, "", 9)
	d.SetTextColor(24, 37, 42)
}

func (d *document) remediationTarget(entry remediationGroup, homepage bool, field func(string, string)) {
	if entry.Upgrade != "" {
		field(d.label("Upgrade to test", "建議驗測版本"), entry.Version+" → "+entry.Upgrade)
		var coveredKEV []string
		for _, id := range entry.UrgentCVEs {
			if !slices.Contains(entry.ResidualUrgentCVEs, id) {
				coveredKEV = append(coveredKEV, id)
			}
		}
		if len(coveredKEV) != 0 {
			field(d.label("KEV findings expected to be addressed", "預計涵蓋的 KEV 弱點"), d.remediationKEVList(coveredKEV, homepage))
		}
	} else {
		field(d.label("Upgrade to test", "建議驗測版本"), d.label("No verified version", "無已驗證版本"))
	}
	if len(entry.ResidualUrgentCVEs) > 0 {
		d.SetTextColor(128, 26, 36)
		label := d.label("KEV findings still to address", "仍待處理的 KEV 弱點")
		if entry.Upgrade != "" {
			label = d.label("KEV findings without confirmed coverage in this version", "此版本未確認涵蓋的 KEV 弱點")
		}
		field(label, d.remediationKEVList(entry.ResidualUrgentCVEs, homepage))
		d.SetTextColor(24, 37, 42)
	}
}

func (d *document) remediationCheckpoint(entry remediationGroup, cardPage int, cardTop float64) {
	urgent := entry.Driver.Priority == ssbom.RemediationUrgent
	if d.PageNo() == cardPage {
		height := d.GetY() - cardTop + 2
		d.SetDrawColor(186, 197, 203)
		if urgent {
			d.SetDrawColor(215, 177, 182)
		}
		d.Rect(margin, cardTop, d.width, height, "D")
		if urgent {
			d.SetFillColor(128, 26, 36)
			d.Rect(margin, cardTop, 1.2, height, "F")
		}
	}
	d.Ln(2)
	d.ensureSpace(4 + 6.5 + 5*lineHeight)
	d.section(d.label("If only action 1 is completed", "若本輪只完成第 1 項"))
	if entry.Upgrade == "" {
		d.write(d.pendingRemediationCoverage(), lineHeight)
	}
	d.SetFillColor(238, 242, 243)
	d.Rect(margin, d.GetY(), d.width, 3*lineHeight+4, "F")
	d.Ln(2)
}

func (d *document) remediationProgress(entry remediationGroup, homepage, complete bool) {
	if homepage {
		d.field(d.label("Cumulative findings expected to be addressed", "累計預計處理的元件弱點紀錄"), strconv.Itoa(entry.CumulativeCovered))
		d.field(d.label("CVEs expected to be addressed across all known affected components", "已知受影響元件均有方案的 CVE 數"), strconv.Itoa(entry.CumulativeFullyCoveredCVEs))
	} else {
		d.field(d.label("Cumulative coverage", "累計預計涵蓋"), fmt.Sprintf(d.label("%d findings · %d CVEs across all known affected components", "%d 筆元件弱點紀錄，%d 個 CVE 的已知受影響元件均有方案"), entry.CumulativeCovered, entry.CumulativeFullyCoveredCVEs))
	}
	if homepage || !complete || entry.RemainingUrgent > 0 || len(entry.KEVCVEs) > 0 {
		d.field(d.label("Components still requiring immediate updates", "仍需立即更新的元件"), d.urgencyCount(entry.RemainingUrgent, complete))
	}
}

func (d *document) defaultUpgradeAction() string {
	return d.label("Test the candidate, then confirm coverage with a new SBOM scan.", "驗測候選版本，再以新版 SBOM 複掃確認。")
}

func (d *document) fixAction(entry remediationGroup, comp ssbom.Component) string {
	if entry.Upgrade != "" {
		return d.label("Test the upgrade to ", "測試升級至 ") + entry.Upgrade
	}
	if entry.KEVVersionPending || comp.ConfirmedInstalledVersion() == "" {
		return d.confirmInstalledVersionAction()
	}
	return d.label("Confirm a fix version or mitigations with the supplier.", "向供應者確認修補版本或緩解措施。")
}

func (d *document) confirmInstalledVersionAction() string {
	return d.label(
		"Confirm the installed version and exposure manually before selecting a fix.",
		"請先人工確認已安裝版本與曝險情形，再選擇修補版本。",
	)
}

func (d *document) remediationPolicy() string {
	return fmt.Sprintf(d.label(
		"ex-sbom policy v%s. Update immediately for a matching CISA KEV entry with an identified installed version. Prioritize remediation for a KEV match with no installed version, or when a finding meets both thresholds (CVSS ≥ %.1f and exploitation signal ≥ %.0f%%). Schedule remediation when either threshold is met. Include findings with known CVSS and a complete signal below the thresholds in routine maintenance. Other findings require more information and rank above routine maintenance, with higher CVSS first. When LEV was disabled at scan time, complete EPSS and KEV are sufficient.",
		"ex-sbom 排序規則 v%s。弱點列入 CISA KEV 且已識別安裝版本時，列為「立即更新」。KEV 命中但安裝版本不明，或同一弱點同時達到兩項門檻（CVSS ≥ %.1f 且綜合利用指標 ≥ %.0f%%），列為「優先安排修補」。僅達一項門檻時，列為「排程處理」。CVSS 已知、利用指標資料完整且兩項均低於門檻，列為「納入例行維護」。其餘列為「補齊資料」，排在納入例行維護之前，並優先處理 CVSS 較高者。若掃描時未啟用 LEV，EPSS 與 KEV 資料齊全即視為完整。"),
		ssbom.RemediationPolicyVersion, ssbom.CVSSThreshold, ssbom.RemediationThreshold*100)
}

func (d *document) repairVersionPolicy() string {
	return fmt.Sprintf(d.label(
		"For npm, Go and crates.io, choose the lowest known stable, compatible fix for the targets. Try all known findings first. If no version can be verified to cover all findings and any CVSS is ≥ %.1f, target high-scoring and unscored findings. Stay within the major version (minor for 0.x). Test and rescan.",
		"npm、Go 與 crates.io 採用能涵蓋目標弱點的最低已知穩定相容版本。優先找能涵蓋全部已知弱點的版本。無法確認全數涵蓋時，若有 CVSS ≥ %.1f 的弱點，改以高分與未評分弱點為目標。維持相同主版，0.x 維持相同次版。更新後請驗測並複掃。"), ssbom.CVSSThreshold)
}

func (d *document) exploitationMethod() string {
	return d.label(
		"NIST CSWP 41, section 3.4, Table 3, Eq. 7 (doi:10.6028/NIST.CSWP.41). EPSS estimates exploitation in the next 30 days. LEV uses historical EPSS to estimate a lower bound for previously observed exploitation (section 4.1). For ranking, the exploitation signal is max(EPSS, LEV, KEV) for each vulnerability. A CISA KEV match contributes 1. A successful check with no match contributes 0. Missing inputs are unknown. “At least” is a lower bound. If it reaches the signal threshold, the known data suffice for that threshold. If it falls below, verify missing inputs before deferring work. The signal ranks vulnerabilities. Actual exposure depends on the deployment. Confirm it with the operations team.",
		"參考 NIST CSWP 41 第 3.4 節表 3、式 7（doi:10.6028/NIST.CSWP.41）。EPSS 估計未來 30 天遭利用的機率。LEV 依歷史 EPSS 推估過去曾觀察到利用的機率下界（第 4.1 節）。每筆弱點的綜合利用指標取 max(EPSS, LEV, KEV)。CISA KEV 命中取 1，查核成功且未列入取 0，缺項記為未知。「至少」表示已知下限。下限已達利用指標門檻時，即可判定此條件成立。下限低於門檻時，請先查證缺項，再決定是否延後。此指標用於排序，實際曝險請由維運單位依部署情形確認。")
}

// rankingBasis uses the finding that set this component's priority.
func (d *document) rankingBasis(driver ssbom.FindingAssessment, source *ssbom.ReportSource, homepage bool) string {
	v := driver.Finding
	score := d.label("Unscored", "未評分")
	if driver.HasCVSS {
		score = "CVSS " + v.CVSSScore
		if v.CVSSVersion != "" {
			score += " (v" + v.CVSSVersion + ")"
		}
	}
	basis := v.ID + " · " + score + " · " + d.rankingSignalForPage(v, driver.Signal, source, homepage)
	// Keep valid inputs visible even when another source determines the maximum.
	input := func(name string, value float64, partial bool, cve string) string {
		percent := probabilityPercent(value)
		if partial {
			percent = d.label("at least ", "至少 ") + percent
		}
		if cve != "" && (cve != v.ID || len(v.CVEIDs) > 1) {
			percent += " (" + cve + ")"
		}
		return " · " + name + " " + percent
	}
	if epss, ok := first.ParseProbability(v.EPSS); ok && showSignalInput(driver.Signal, "EPSS", v.EPSSCVE, v) {
		basis += input("EPSS", epss, v.EPSSPartial, v.EPSSCVE)
	}
	if lev, ok := v.VerifiedLEV(); ok && !source.LEVDisabled() && showSignalInput(driver.Signal, "LEV", v.LEVCVE, v) {
		basis += input("LEV", lev, v.LEVPartial, v.LEVCVE)
	}
	return basis
}

// A winning input with a different or ambiguous CVE still needs attribution.
func showSignalInput(signal ssbom.ExploitationSignal, name, cve string, v ssbom.Vuln) bool {
	return !slices.Contains(signal.Sources, name) || len(v.CVEIDs) > 1 || cve != "" && cve != v.ID
}

func (d *document) rankingSignal(v ssbom.Vuln, signal ssbom.ExploitationSignal, source *ssbom.ReportSource) string {
	return d.rankingSignalForPage(v, signal, source, false)
}

func (d *document) rankingSignalForPage(v ssbom.Vuln, signal ssbom.ExploitationSignal, source *ssbom.ReportSource, homepage bool) string {
	kev, ids := v.KEVEvidence()
	value := d.exploitationValue(signal)
	if kev == ssbom.KEVListed {
		value = d.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）")
		if len(ids) > 1 || ids[0] != v.ID {
			value += " · " + d.remediationKEVList(ids, homepage)
		}
		for _, name := range signal.Sources {
			if name != "KEV" {
				value += " · " + name
			}
		}
	}
	missing := []string{}
	if _, ok := first.ParseProbability(v.EPSS); !ok {
		missing = append(missing, "EPSS")
	}
	if source.LEVDisabled() {
		if kev != ssbom.KEVListed && signal.Available {
			value = d.label("Enabled-source maximum: ", "已啟用來源最大值：") + value
		}
		value += d.label(" (LEV disabled)", "（LEV 停用）")
	} else if _, ok := v.VerifiedLEV(); !ok {
		missing = append(missing, "LEV")
	}
	if kev == ssbom.KEVUnlisted {
		value += d.label(" · Not listed in KEV", " · KEV 未列入")
	} else if kev == ssbom.KEVUnknown {
		if len(v.CVEIDs) == 0 && !cisa.IsCVE(v.ID) {
			value += d.label(" · KEV unknown (no CVE to check)", " · KEV 未知（無 CVE 可比對）")
		} else {
			missing = append(missing, "KEV")
		}
	}
	if len(missing) > 0 {
		value += d.label(" · No complete data: ", " · 資料不足：") + strings.Join(missing, ", ")
	}
	return d.label("Exploitation signal ", "綜合利用指標 ") + value
}

func (d *document) exploitationValue(signal ssbom.ExploitationSignal) string {
	if !signal.Available {
		return d.label("Insufficient data", "資料不足")
	}
	percent := probabilityPercent(signal.Value)
	if !signal.Complete {
		percent = d.label("At least ", "至少 ") + percent
	}
	if len(signal.Sources) > 0 {
		percent += fmt.Sprintf(d.label(" (from %s)", "（取自 %s）"), strings.Join(signal.Sources, ", "))
	}
	return percent
}

func probabilityPercent(score float64) string {
	// Correct for scaling error without crossing the original score.
	hundredths := math.Floor(math.Nextafter(score*10000, math.Inf(1)))
	if hundredths/10000 > score {
		hundredths--
	}
	value := hundredths / 100
	return strings.TrimRight(strings.TrimRight(strconv.FormatFloat(value, 'f', 2, 64), "0"), ".") + "%"
}
