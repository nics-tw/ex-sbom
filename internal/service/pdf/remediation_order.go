// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"strings"

	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) priorityName(priority ssbom.RemediationPriority) string {
	switch priority {
	case ssbom.RemediationUrgent:
		return d.label("Top priority", "最優先")
	case ssbom.RemediationElevated:
		return d.label("Second priority", "優先")
	case ssbom.RemediationAttention:
		return d.label("Third priority", "次優先")
	case ssbom.RemediationRoutine:
		return d.label("Below thresholds", "低於門檻")
	default:
		return d.label("Not enough data", "資料不足")
	}
}

func (d *document) priorityScale(priority ssbom.RemediationPriority, x, y float64) {
	filled := map[ssbom.RemediationPriority]int{
		ssbom.RemediationUrgent: 4, ssbom.RemediationElevated: 3, ssbom.RemediationAttention: 2, ssbom.RemediationRoutine: 1,
	}[priority]
	d.artifact(func() {
		if filled == 0 {
			d.SetFillColor(209, 213, 219)
			d.RoundedRect(x, y, 28.5, 9, 1, "1234", "F")
			return
		}
		for i := range 4 {
			left := x + 7.5*float64(i)
			if i >= filled {
				d.SetFillColor(255, 255, 255)
				d.SetDrawColor(107, 114, 128)
				d.SetLineWidth(ruleHeight)
				d.RoundedRect(left+ruleHeight/2, y+ruleHeight/2, 6-ruleHeight, 9-ruleHeight, 0.7, "1234", "FD")
				continue
			}
			d.SetFillColor(55, 65, 81)
			if priority == ssbom.RemediationUrgent {
				d.SetFillColor(alarm[0], alarm[1], alarm[2])
			}
			d.RoundedRect(left, y, 6, 9, 1, "1234", "F")
		}
	})
	if filled == 0 {
		mark := font{size: 8.5, leading: 9, bold: true, color: ink}
		d.paragraph(nil, d.wrap("?", mark, pageWidth), x, y, 28.5, mark, alignCenter)
	}
}

func (d *document) onlyMalicious() bool {
	return d.affected == 0 && d.malicious > 0
}

func (d *document) remediationOrder() {
	title := d.label("Remediation order", "修補順序表")
	if !d.onlyMalicious() {
		d.newPage(title)
	}
	d.reach(pageOrder)
	d.sectionTitle(title)
	if d.onlyMalicious() {
		d.y += 28
	} else {
		d.y += 25
		d.note(d.orderNote())
		d.y += 7
	}
	columns := []column{{52, 20, "順位"}, {78, 163, "元件與目前版本"}, {252, 56, "最高嚴重程度"}, {319, 37, "修補版本"}, {367, 180, "修補情形"}}
	if d.language == English {
		columns = []column{{52, 27, "Order"}, {83, 162, "Component and current version"}, {255, 58, "Max severity"}, {324, 52, "Fix version"}, {387, 160, "Fix status"}}
	}
	t := d.newTable(title, columns, d.continuedTitle(title))
	counts := map[ssbom.RemediationPriority]int{}
	for _, row := range d.repairs {
		counts[row.priority] += row.instances
	}
	t.header()
	for i, row := range d.repairs {
		cells := d.orderCells(i+1, row, columns)
		if i == 0 || d.repairs[i-1].priority != row.priority {
			t.groupRow = nil
			opening := t.rowHeight(cells)
			if opening > pageBottom-t.freshTop()-groupHeight {
				opening = cellPadding + 3*bodyFont.leading
			}
			if t.y+groupHeight+opening > pageBottom {
				t.nextPage()
			}
			t.groupRow = func(repeated bool) { d.priorityRow(t, row.priority, counts[row.priority], repeated) }
			t.groupRow(false)
		}
		t.row(cells)
	}
}

func (d *document) orderNote() string {
	note := d.labelf("Sorted by priority (see page %s for how it is set). Versions in bold are recommended.",
		"依處理等級排序（判定方式見第 %s 頁），粗體是建議版本。", d.refer(pageMethod))
	if d.catalogMissing() {
		note += "\n" + d.label("KEV catalog not obtained; priorities do not reflect KEV and may be too low.", "未取得 KEV 目錄，等級沒有計入 KEV，可能偏低。")
	}
	if known := d.source.HasDependencyInfo; !d.hasEdges && (known == nil || !*known) {
		note += "\n" + d.label("The SBOM has no dependency relationships, so parents are not shown.", "SBOM 未提供相依關係，無法列出元件由誰帶入。")
	}
	return note
}

func (d *document) priorityRow(t *table, priority ssbom.RemediationPriority, count int, repeated bool) {
	tint, style := color{243, 244, 246}, columnFont
	if priority == ssbom.RemediationUrgent {
		tint, style = color{254, 242, 242}, columnFont.in(alarm)
	}
	d.fill(pageLeft, d.y, pageWidth, groupHeight, tint)
	d.priorityScale(priority, 52, d.y+7.75)
	var e *element
	if !repeated {
		e = t.element.add("TR", "").add("TH", groupHeader)
	}
	d.say(e.add("P", ""), d.priorityName(priority), 92.5, d.y+5.75, style)
	total := d.wrap(d.counted(count, "%s component", "%s components", "%s 個元件"), bodyFont, pageWidth)
	d.paragraph(e.add("P", ""), total, 0, d.y+5.75, 543, bodyFont, alignRight)
	d.y += groupHeight
}

func (d *document) orderCells(rank int, row repair, columns []column) []cell {
	name := d.textCell(row.name, columnFont, columns[1].width)
	name.header = true
	grey := bodyFont.in(muted)
	name = name.add(block{text: d.wrap(d.breakAtClauses(d.currentVersion(row), grey, columns[1].width), grey, columns[1].width), font: grey}, 1)

	level := d.textCell(d.label("N/A", "不適用"), bodyFont, columns[2].width)
	if !row.malicious {
		level = d.severityCell(row.level, 8.67, 3.25, 5.8)
		if row.maybeHigher {
			level = level.add(block{text: d.wrap(d.label("Or higher", "可能更高"), grey, columns[2].width), font: grey}, 1)
		}
	}

	status := d.textCell(d.breakAtClauses(d.repairStatus(row, columns[4].width), bodyFont, columns[4].width), bodyFont, columns[4].width)
	version := d.textCell(d.label("No fix listed", "公告未列"), bodyFont, columns[4].x-columns[3].x)
	if row.fix != fixUnlisted {
		style := bodyFont
		style.bold = row.fix == fixRecommended
		version = d.textCell(row.fixVersion, style, columns[3].width)
		if len(version.blocks[0].text.lines) > 1 {
			version = d.textCell(row.fixVersion, style, columns[4].x+columns[4].width-columns[3].x)
			status.blocks[0].top = version.height()
		}
		if row.fix == fixListed {
			version = version.add(block{text: d.wrap(d.label("In advisory", "公告列出"), grey, pageWidth), font: grey}, 1)
		}
	}
	return []cell{d.textCell(grouped(rank), bodyFont, pageWidth), name, level, version, status}
}

func (d *document) severityCell(level int, left, center, size float64) cell {
	return cell{blocks: []block{{
		text: d.wrap(d.severityName(level), bodyFont, pageWidth), font: bodyFont, left: left, mark: level + 1, markCenter: center, markSize: size,
	}}}
}

func (d *document) currentVersion(row repair) string {
	version := d.label("Version not recorded", "版本未記錄")
	if row.version != "" {
		version = d.label("Current ", "目前 ") + row.version
		if row.unknownVersion != versionKnown {
			version = d.label("SBOM: ", "SBOM 記載 ") + row.version
		}
	}
	state := ""
	if row.malicious {
		state = d.label("Malicious package", "惡意套件")
	}
	if row.kev {
		state = joinNonEmpty(" · ", state, d.label("Known exploitation", "已知遭利用"))
	}
	group := ""
	if row.identical > row.instances {
		group = d.labelf("%s of %s components", "%[2]s 個中的 %[1]s 個", row.instances, row.identical)
	} else if row.instances > 1 {
		group = d.labelf("%s components", "共 %s 個元件", row.instances)
	}
	return joinNonEmpty(" · ", version, state, group)
}

func (d *document) versionProblem(gap versionGap) string {
	switch gap {
	case versionConflict:
		return d.label("Installed version unknown (inconsistent version data in SBOM)", "安裝版本不明（SBOM 內的版本資訊不一致）")
	case versionIncomplete:
		return d.label("Installed version unknown (incomplete version in SBOM)", "安裝版本不明（SBOM 記載的版本不完整）")
	default:
		return d.label("Installed version unknown (version was not checked during import)", "安裝版本不明（匯入時沒有核對版本）")
	}
}

func (d *document) repairStatus(row repair, width float64) string {
	if row.malicious {
		remove := d.label("Stop using it and remove it; another package can be used. Check environments where it was installed, such as developer computers and servers",
			"停止使用並移除，可改用其他套件。\n檢查開發電腦、伺服器等曾安裝的環境")
		if row.unknownVersion != versionKnown {
			return d.versionProblem(row.unknownVersion) + d.label(". If it is the malicious version: s"+strings.TrimPrefix(remove, "S"), "。\n如果是惡意版本："+remove)
		}
		return remove
	}
	if row.fix == fixUnlisted {
		advice := d.label("You can ask the supplier about a fix schedule and mitigations, or disable or restrict the affected feature",
			"可向供應者確認修補時程與緩解措施，或停用、限制受影響功能")
		if row.unknownVersion != versionKnown {
			advice = d.versionProblem(row.unknownVersion) + d.label(". ", "。\n") + advice
		}
		return advice + d.parentStatus(row, width)
	}
	if row.unknownVersion != versionKnown {
		return d.versionProblem(row.unknownVersion) + d.label("; expected fixes not calculated", "，\n沒有計算預計修補的筆數")
	}
	status := d.expectedFixes(row)
	if row.newMajor {
		status += d.label(". New major version, may be incompatible", "。跨主版，可能不相容")
	} else if row.newMinor {
		status += d.label(". New minor version of 0.x, may be incompatible", "。0.x 跨次版，可能不相容")
	}
	return status + d.parentStatus(row, width)
}

func (d *document) expectedFixes(row repair) string {
	fixed, total := len(row.fixes), len(row.findings)
	if len(row.left) == 0 {
		text := d.labelf("Expected fixes: %s of %[1]s", "預計修補全部 %s 筆", fixed*row.instances)
		if unscored := countUnscored(row.fixes); unscored > 0 && unscored < fixed {
			text += d.labelf(", %s with no CVSS score", "，其中 %s 筆沒有分數", unscored*row.instances)
		}
		if row.instances > 1 {
			text += d.labelf(" (%s each)", "（每個 %s 筆）", fixed)
		}
		return text
	}
	text := d.labelf("Expected fixes: %s of %s", "預計修補 %[1]s 筆", fixed, total)
	if row.instances > 1 {
		text = d.labelf("Expected fixes per component: %s of %s", "每個元件預計修補 %[1]s 筆", fixed, total)
	}
	leftKEV := containsKEV(row.left)
	separator := d.label("; ", "，")
	if !leftKEV && containsKEV(row.fixes) {
		text += d.label(", including the known exploited finding", "，含已知遭利用的弱點")
		separator = d.label("; ", "；\n")
	}
	text += separator + d.labelf("%s left", "還剩 %s 筆", len(row.left))
	if leftKEV {
		text += d.label(", including a known exploited finding", "，含已知遭利用的弱點")
	}
	return text + d.leftSeverity(row.left)
}

func (d *document) leftSeverity(left []finding) string {
	highest, unscored := severityUnknown, countUnscored(left)
	for _, f := range left {
		highest = max(highest, f.level)
	}
	if highest == severityUnknown {
		return d.label(" (no CVSS score)", "（沒有分數）")
	}
	text := d.label(" (max: ", "（最高：") + d.severityName(highest)
	if unscored > 0 {
		text += d.labelf("; %s with no CVSS score", "；%s 筆沒有分數", unscored)
	}
	return text + d.label(")", "）")
}

func countUnscored(findings []finding) int {
	count := 0
	for _, f := range findings {
		if f.level == severityUnknown {
			count++
		}
	}
	return count
}

func containsKEV(findings []finding) bool {
	for _, f := range findings {
		if f.kev == ssbom.KEVListed {
			return true
		}
	}
	return false
}

func (d *document) parentStatus(row repair, width float64) string {
	if len(row.parents) == 0 {
		return ""
	}
	name := brief(cmp.Or(d.names[row.parents[0]], row.parents[0]), 120)
	if rank := d.ranks[row.parents[0]]; rank > 0 {
		name += d.labelf(" (order %s)", "（順位 %s）", rank)
	} else {
		name += d.label("", " ")
	}
	if d.language == English {
		if len(row.parents) > 1 {
			return ".\n" + grouped(len(row.parents)) + " parents, including " + name
		}
		return ".\nParent: " + name
	}
	parent := "。\n由 " + name
	if len(row.parents) == 1 {
		return parent + "帶入"
	}
	others := "等 " + grouped(len(row.parents)) + " 個元件帶入"
	if d.measure("由 "+name, bodyFont) <= width && d.measure("由 "+name+others, bodyFont) > width {
		parent += "\n"
	}
	return parent + others
}
