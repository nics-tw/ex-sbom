// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"fmt"
	"math"
	"strconv"
	"strings"

	"ex-sbom/client/cisa"
	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) remediationMetrics(tasks, covered, findings int) {
	const gap, padding = 3.0, 2.0
	metrics := []struct {
		label string
		value string
	}{
		{d.label("Remediation tasks", "修補工作項數"), strconv.Itoa(tasks)},
		{d.label("Findings expected to be addressed", "建議版本預計涵蓋的弱點紀錄"), fmt.Sprintf("%d / %d", covered, findings)},
		{d.label("Findings to follow up", "仍需追蹤的弱點紀錄"), strconv.Itoa(findings - covered)},
	}
	width := (d.width - 2*gap) / 3
	d.SetFont(reportFont, "", 9)
	height := 0.0
	for _, metric := range metrics {
		height = max(height, float64(len(d.wrap(metric.label, width-2*padding)))*lineHeight)
	}
	height += 2*padding + 8
	d.ensureSpace(height + 2)
	y := d.GetY()
	for i, metric := range metrics {
		x := margin + float64(i)*(width+gap)
		d.SetFillColor(238, 242, 243)
		d.Rect(x, y, width, height, "F")
		d.SetFont(reportFont, "", 9)
		for n, line := range d.wrap(metric.label, width-2*padding) {
			d.SetXY(x+padding, y+padding+float64(n)*lineHeight)
			d.textCell(width-2*padding, lineHeight, line, 0)
		}
		d.SetFont(reportFont, "", 15)
		d.SetXY(x+padding, y+height-padding-8)
		d.CellFormat(width-2*padding, 8, metric.value, "", 0, "L", false, 0, "")
	}
	d.SetFont(reportFont, "", 9)
	d.SetXY(margin, y+height+2)
}

// Keep the two priority accents consistent everywhere the PDF names an action.
func (d *document) setPriorityColor(priority ssbom.RemediationPriority) {
	switch priority {
	case ssbom.RemediationUrgent:
		d.SetTextColor(128, 26, 36)
	case ssbom.RemediationElevated:
		d.SetTextColor(117, 71, 0)
	default:
		d.SetTextColor(24, 37, 42)
	}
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
	return d.label("Coverage unverified. Confirm the installed version first.", "尚未確認修補範圍。請先確認已安裝版本。")
}

func (d *document) remediationSummary(groups []remediationGroup, entries []ssbom.ComponentAssessment, components map[string]ssbom.Component, total int, source *ssbom.ReportSource, evidenceComplete bool) int {
	d.section(d.label("Remediation summary", "修補摘要"))
	if len(entries) == 0 {
		if source.Status == ssbom.QueryCompleted {
			d.remediationCounts(groups, entries, components, total, evidenceComplete)
			d.write(d.label("No remediation items for this query. See Component inventory for the packages in scope.",
				"本次無修補項目。元件與版本請見「元件清單」。"), lineHeight)
		} else {
			d.write(d.label("No remediation order established yet. Verify query coverage before deferring work.",
				"目前無法判定修補順序。請先核對弱點查詢範圍，再決定是否延後處理。"), lineHeight)
		}
		return 0
	}
	if !evidenceComplete {
		d.write(d.label("Evidence incomplete. Check KEV coverage before deferring work.", "資料不完整。延後修補前，請核對 KEV 涵蓋範圍。"), lineHeight)
	}
	if source.Status != ssbom.QueryCompleted {
		d.write(d.label("Coverage counts include only recorded findings.", "涵蓋數僅計已取得的弱點紀錄。"), lineHeight)
	}
	d.remediationCounts(groups, entries, components, total, evidenceComplete)
	link := d.AddLink()
	for _, line := range d.wrap(d.label("View remediation order", "查看修補順序表"), d.width) {
		d.ensureSpace(lineHeight)
		d.SetTextColor(20, 76, 88)
		d.Link(d.GetX(), d.GetY(), d.GetStringWidth(line.display), lineHeight, link)
		d.textCell(d.width, lineHeight, line, 1)
	}
	d.setPriorityColor(ssbom.RemediationRoutine)
	return link
}

func (d *document) remediationCounts(groups []remediationGroup, entries []ssbom.ComponentAssessment, components map[string]ssbom.Component, total int, complete bool) {
	urgent, known, covered := 0, 0, 0
	for _, entry := range entries {
		if entry.Driver.Priority == ssbom.RemediationUrgent {
			urgent++
		}
		known += len(components[entry.Key].Vulns)
	}
	if len(groups) > 0 {
		covered = groups[len(groups)-1].CumulativeCovered
	}
	if urgent > 0 {
		d.setPriorityColor(ssbom.RemediationUrgent)
	}
	d.field(d.label("Components to update immediately", "需立即更新的元件"), d.urgencyCount(urgent, complete))
	d.setPriorityColor(ssbom.RemediationRoutine)
	d.Ln(2)
	d.remediationMetrics(len(groups), covered, known)
	d.field(d.label("Components with findings / total", "有弱點的元件／全部元件"), fmt.Sprintf("%d / %d", len(entries), total))
}

func (d *document) remediationPriorityCounts(entries []ssbom.ComponentAssessment, complete bool) {
	counts := make(map[ssbom.RemediationPriority]int)
	for _, entry := range entries {
		counts[entry.Driver.Priority]++
	}
	heading := d.label("Remediation priorities", "修補分級")
	if !complete {
		heading = d.label("Assigned priorities for recorded findings", "目前紀錄的分級件數")
	}
	d.ensureSpace(5 * lineHeight)
	d.write(heading, lineHeight)
	d.priorityCounts(counts)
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
		if counts[priority] > 0 {
			d.setPriorityColor(priority)
		}
		for i, line := range lines {
			d.SetXY(x+1, y+float64(i)*4)
			d.textCell(width-2, 4, line, 0)
		}
		d.setPriorityColor(ssbom.RemediationRoutine)
	}
	for priority := ssbom.RemediationUrgent; priority >= ssbom.RemediationRoutine; priority-- {
		x := margin + float64(ssbom.RemediationUrgent-priority)*width
		if counts[priority] > 0 {
			d.setPriorityColor(priority)
		}
		d.SetXY(x, y+height)
		d.CellFormat(width-1, 4.5, strconv.Itoa(counts[priority]), "", 0, "R", false, 0, "")
		d.setPriorityColor(ssbom.RemediationRoutine)
	}
	d.SetXY(margin, y+height+5)
	d.SetFont(reportFont, "", 9)
}

func (d *document) remediationContinuation(groups []remediationGroup, bom ssbom.FormattedSBOM, levels map[string]int, link int) {
	d.AddPage()
	d.SetLink(link, d.GetY(), d.PageNo())
	d.reportTable(d.label("Remediation order", "修補順序表"),
		d.remediationOrderNote(), []float64{28, d.width - 133, 24, 43, 38},
		d.remediationHeaders(), d.remediationRows(groups, bom, levels), 0)
}

func (d *document) remediationOrderNote() string {
	return d.label(
		"Test the recommended version. After updating, import a new SBOM and rescan. A dash means no fix version could be verified.",
		"測試建議版本。更新後，匯入新版 SBOM 複掃。破折號表示尚無可確認版本。",
	)
}

func (d *document) remediationHeaders() []string {
	return []string{
		d.label("Order and priority", "順位與等級"), d.label("Component and current version", "元件與目前版本"),
		d.label("Target version", "建議升級版本"), d.label("Expected fixes and next action", "預計修補與下一步"),
		d.label("Ranking factors", "排序依據"),
	}
}

func (d *document) remediationRows(entries []remediationGroup, bom ssbom.FormattedSBOM, levels map[string]int) []reportTableRow {
	rows := make([]reportTableRow, 0, len(entries))
	for i, entry := range entries {
		component := bom.ComponentInfo[entry.Key]
		version := cmp.Or(entry.Upgrade, "—")
		details := d.remediationActions(entry, component, levels[entry.Key])
		rank := strconv.Itoa(i + 1)
		if entry.Driver.Priority != ssbom.RemediationReview {
			rank += "\n" + d.remediationPriorityLabel(entry.Driver.Priority)
		}
		name := entry.Name
		if name == "" {
			name = d.label("Unnamed component", "未具名元件")
		}
		title := entry.title
		if entry.Version != "" {
			if suffix, ok := strings.CutPrefix(title, name+" "+entry.Version); ok {
				title = name + "\n" + strings.TrimSpace(entry.Version+suffix)
			}
		}
		rows = append(rows, reportTableRow{
			Cells:       []string{rank, title, version, strings.Join(details, "\n"), d.rankingFactors(entry.Driver, bom.ReportSource)},
			Priority:    entry.Driver.Priority,
			HasUpgrade:  entry.Upgrade != "",
			HasFollowUp: entry.Upgrade == "" || entry.Covered < len(component.Vulns) || len(entry.ResidualUrgentCVEs) > 0,
		})
	}
	return rows
}

func (d *document) remediationActions(entry remediationGroup, component ssbom.Component, level int) []string {
	coverage := ""
	instances := max(len(entry.keys), 1)
	if entry.Upgrade == "" {
		coverage = d.fixAction(entry, component)
	} else if entry.Covered == len(component.Vulns) {
		count := entry.Covered * instances
		coverage = fmt.Sprintf(d.label("All %d findings", "全部 %d 筆"), count)
		if count == 1 {
			coverage = d.label("1 of 1 finding", "全部 1 筆")
		}
	} else {
		coverage = fmt.Sprintf(d.label("Expected fixes: %d\nFollow-up findings: %d", "預計修補 %d 筆\n另有 %d 筆需追蹤"),
			entry.Covered*instances, (len(component.Vulns)-entry.Covered)*instances)
	}
	details := []string{coverage}
	if entry.Driver.Priority == ssbom.RemediationUrgent {
		details = append(details, d.label("Confirm deployment and exposure.", "確認實際部署與曝險。"))
	}
	if level > 0 {
		details = append(details, d.label("Confirm the parent dependency and available version.", "確認上游相依元件與可用版本。"))
	}
	if len(entry.ResidualUrgentCVEs) > 0 {
		details = append(details, d.label("Follow up on remaining KEV findings.", "繼續追蹤尚未確認涵蓋的 KEV 弱點。"))
	}
	return details
}

func (d *document) rankingFactors(driver ssbom.FindingAssessment, source *ssbom.ReportSource) string {
	v := driver.Finding
	epss, cvss, lev := d.riskIndicatorValues(v, source)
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

func (d *document) riskIndicatorValues(v ssbom.Vuln, source *ssbom.ReportSource) (string, string, string) {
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
	return epss, cvss, lev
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

func (d *document) fixAction(entry remediationGroup, comp ssbom.Component) string {
	if entry.KEVVersionPending || comp.ConfirmedInstalledVersion() == "" {
		return d.confirmInstalledVersionAction()
	}
	return d.label("Request a fix version from the supplier. If unavailable, request mitigations.", "向供應者確認修補版本。若無版本，請提供緩解措施。")
}

func (d *document) confirmInstalledVersionAction() string {
	return d.label(
		"Confirm the installed version and exposure.",
		"確認已安裝版本與曝險情形。",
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
		"NIST CSWP 41, section 3.4, Table 3, Eq. 7 (doi:10.6028/NIST.CSWP.41). EPSS estimates exploitation in the next 30 days. LEV uses historical EPSS to estimate a lower bound for previously observed exploitation (section 4.1). For ranking, the exploitation signal is max(EPSS, KEV, LEV) for each vulnerability. A CISA KEV match contributes 1. A successful check with no match contributes 0. Missing inputs are unknown. The signal ranks vulnerabilities. Actual exposure depends on the deployment. Confirm it with the operations team.",
		"參考 NIST CSWP 41 第 3.4 節表 3、式 7（doi:10.6028/NIST.CSWP.41）。EPSS 估計未來 30 天遭利用的機率。LEV 依歷史 EPSS 推估過去曾觀察到利用的機率下界（第 4.1 節）。每筆弱點的綜合利用指標取 max(EPSS, KEV, LEV)。CISA KEV 命中取 1，查核成功且未列入取 0，缺項記為未知。此指標用於排序，實際曝險請由維運單位依部署情形確認。")
}

func (d *document) rankingSignal(v ssbom.Vuln, signal ssbom.ExploitationSignal, source *ssbom.ReportSource) string {
	kev, ids := v.KEVEvidence()
	value := d.exploitationValue(signal)
	if kev == ssbom.KEVListed {
		value = d.label("Known exploitation (CISA KEV)", "已知遭利用（CISA KEV）")
		if len(ids) > 1 || ids[0] != v.ID {
			value += " · " + strings.Join(ids, ", ")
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
