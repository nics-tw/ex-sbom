// SPDX-License-Identifier: MIT

package pdf

import (
	"strings"

	ssbom "ex-sbom/internal/service/sbom"
)

var (
	numberFont = font{size: 28, leading: 34, bold: true, color: ink}
	labelFont  = font{size: 10.5, leading: 15, color: ink}
	noteFont   = font{size: 9.5, leading: 17, color: muted}
	countFont  = font{size: 14, leading: 20, bold: true, color: ink}
)

const (
	figureLeft   = 57.0
	figureWidth  = 490.0
	asideLeft    = 208.5
	figureHeight = 51.0
)

type figure struct {
	value, label string
}

type overviewSection struct {
	title, side string
	height      float64
	draw        func(y float64)
}

func (d *document) overview() {
	d.newPage("")
	y := d.masthead()
	if d.malicious > 0 {
		y = d.maliciousAlert(y) + 36
	} else {
		y += 38
	}
	sections := []overviewSection{d.queryResults()}
	if d.affected == 0 {
		d.overviewSection(sections[0], y)
		d.y = y + sections[0].height
		if d.incomplete {
			d.y += 8
			d.say(d.root.add("P", ""), d.incompleteNote(), pageLeft, d.y, noteFont)
			d.y += noteFont.leading
		}
		d.y += 48
		return
	}
	sections = append(sections, d.knownExploitation(), d.severities(), d.fixVersions())
	notes := d.overviewNotes()
	notesTop := 782 - notes.height(noteFont)
	gap := notesTop - y
	for _, section := range sections {
		gap -= section.height
	}
	gap = max(gap/float64(len(sections)), 12)
	for _, section := range sections {
		if y+section.height > notesTop {
			d.newPage(d.label("Overview", "概覽"))
			y = pageTop
		}
		d.overviewSection(section, y)
		y += section.height + gap
	}
	for i := range notes.lines {
		d.lines(d.root.add("P", ""), notes, i, i+1, pageLeft, notesTop+float64(i)*noteFont.leading, 0, noteFont, alignLeft)
	}
	d.y = pageBottom
}

func (d *document) masthead() float64 {
	report := d.label("Software Bill of Materials (SBOM) Analysis Report", "軟體物料清單（SBOM）分析報告")
	d.say(d.root.add("P", ""), report, pageLeft, 34, font{size: 10.5, leading: 15, color: theme})
	nameFont := font{size: 24, leading: 32, bold: true, color: ink}
	name := d.wrap(d.projectName(), nameFont, pageWidth)
	if len(name.lines) > 2 {
		nameFont.size, nameFont.leading = 18, 25
		name = d.fit(d.projectName(), nameFont, pageWidth, 3)
	}
	d.paragraph(d.root.add("H1", ""), name, pageLeft, 52, 0, nameFont, alignLeft)
	y := 52 + name.height(nameFont) + 7

	details := []string{d.reportTime()}
	if d.source.QueriedAt == nil && d.states[queryUnrecorded] > 0 {
		details = append(details, d.label("Vulnerability query time not recorded", "弱點查詢時間未記錄"))
	}
	subtitleFont := labelFont.in(muted)
	version := ""
	if d.report.Version != "" {
		version = d.label("Version ", "版本 ") + d.report.Version
	}
	subtitle := d.wrap(joinNonEmpty(" · ", append([]string{version}, details...)...), subtitleFont, pageWidth)
	if len(subtitle.lines) > 1 {
		lead := d.fit(version, subtitleFont, pageWidth, 2)
		d.paragraph(d.root.add("P", ""), lead, pageLeft, y, 0, subtitleFont, alignLeft)
		y += lead.height(subtitleFont)
		subtitle = d.wrap(strings.Join(details, " · "), subtitleFont, pageWidth)
	}
	d.paragraph(d.root.add("P", ""), subtitle, pageLeft, y, 0, subtitleFont, alignLeft)
	return y + subtitle.height(subtitleFont) + 24
}

func (d *document) maliciousAlert(y float64) float64 {
	var packages []repair
	unknown := false
	for _, row := range d.repairs {
		if row.malicious {
			packages = append(packages, row)
			unknown = unknown || row.unknownVersion != versionKnown
		}
	}
	title := d.label("Malicious package", "惡意套件")
	if len(packages) > 1 {
		title = d.label("Malicious packages", "惡意套件")
	}
	if unknown {
		title = d.label("Possible malicious package", "可能含有惡意套件")
	}
	name := joinNonEmpty(" ", brief(packages[0].name, 60), brief(packages[0].version, 30))
	where := d.labelf(". See page %s.", "，處理方式見第 %s 頁。", d.refer(pageOrder))
	var text string
	switch {
	case d.affected == 0 && len(packages) > 1:
		text = d.labelf("Systems that installed any of the %s malicious packages below may be affected.", "曾安裝下表 %s 個惡意套件的環境可能已受影響。", len(packages))
	case len(packages) > 1:
		text = d.labelf("Systems that installed any of these %s packages may be affected", "曾安裝這 %s 個惡意套件的環境可能已受影響", len(packages)) + where
	default:
		text = d.labelf("Systems that installed %s may be affected", "曾安裝 %s 的環境可能已受影響", name)
		if unknown {
			text = d.labelf("Installed version of %s unknown. Systems that installed the malicious version may be affected",
				"%s 的安裝版本不明。如果裝過惡意版本，環境可能已受影響", brief(packages[0].name, 60))
		}
		if d.affected == 0 {
			where = d.label(".", "。")
		}
		text += where
	}
	titleStyle := font{size: 10.5, leading: 15, bold: true, color: alarm}
	left := 62 + d.measure(title, titleStyle) + 12
	text = d.breakAfter(text, d.label("affected.", "影響，"), labelFont, pageRight-14-left)
	message := d.wrap(text, labelFont, pageRight-14-left)
	height := message.height(labelFont) + 23
	d.artifact(func() { d.outline(pageLeft, y, pageWidth, height, ruleHeight, alarm) })
	e := d.root.add("P", "")
	d.paragraph(e, d.wrap(title, titleStyle, pageWidth).spaced(), 62, y+11.5, 0, titleStyle, alignLeft)
	d.paragraph(e, message, left, y+11.5, 0, labelFont, alignLeft)
	return y + height
}

func (d *document) overviewSection(section overviewSection, y float64) {
	d.Bookmark(section.title, 0, y)
	d.y = y
	width := d.say(d.root.add("H2", ""), section.title, pageLeft, y, titleFont)
	if section.side != "" {
		d.say(d.root.add("P", ""), section.side, pageLeft+width+8, y+2, labelFont.in(muted))
	}
	section.draw(y)
}

func (d *document) figures(figures []figure, y float64) {
	width := figureWidth / float64(len(figures))
	for i, f := range figures {
		d.figure(f, figureLeft+float64(i)*width, y, width)
	}
}

func (d *document) figure(f figure, x, y, width float64) {
	e := d.root.add("P", "")
	d.paragraph(e, d.wrap(f.value, numberFont, pageWidth).spaced(), x, y-0.7, width, numberFont, alignCenter)
	d.paragraph(e, d.figureLabel(f, width), x, y+36.5, width, labelFont, alignCenter)
}

func (d *document) figureLabel(f figure, width float64) paragraph {
	return d.wrap(f.label, labelFont, width-6)
}

func (d *document) figureSection(title, side string, figures []figure) overviewSection {
	lines := 1
	for _, f := range figures {
		lines = max(lines, len(d.figureLabel(f, figureWidth/float64(len(figures))).lines))
	}
	return overviewSection{
		title: title, side: side, height: 34 + figureHeight + float64(lines-1)*labelFont.leading,
		draw: func(y float64) { d.figures(figures, y+34) },
	}
}

type remark struct {
	text string
	font font
}

func (d *document) aside(title, side string, value figure, remarks []remark) overviewSection {
	paragraphs := make([]paragraph, len(remarks))
	lines := 0
	for i, r := range remarks {
		paragraphs[i] = d.wrap(r.text, r.font, pageRight-asideLeft)
		lines += len(paragraphs[i].lines)
	}
	top := max((figureHeight-17*float64(lines))/2, -6.5)
	return overviewSection{
		title: title, side: side, height: 34 + max(figureHeight, top+17*float64(lines)),
		draw: func(y float64) {
			if value.label == "" {
				state := font{size: 14, leading: 34, bold: true, color: ink}
				d.paragraph(d.root.add("P", ""), d.wrap(value.value, state, pageWidth), figureLeft, y+34+8.5, figureWidth/3, state, alignCenter)
			} else {
				d.figure(value, figureLeft, y+34, figureWidth/3)
			}
			at := y + 34 + top
			for i, r := range remarks {
				d.paragraph(d.root.add("P", ""), paragraphs[i], asideLeft, at, 0, r.font, alignLeft)
				at += paragraphs[i].height(r.font)
			}
		},
	}
}

func (d *document) queryResults() overviewSection {
	title := d.label("Query results", "查詢結果")
	total := d.counted(len(d.listings), "%s component", "%s components", "共 %s 個元件")
	unknown := remark{d.label("It is not yet known whether they have vulnerabilities.", "還不能確定有沒有弱點。"), leadFont.strong()}
	none := d.affected == 0 && d.malicious == 0
	if none && len(d.listings) > 0 {
		switch len(d.listings) {
		case d.states[unqueried]:
			return d.aside(title, total, figure{grouped(len(d.listings)), d.label("Not queried", "未查詢")}, []remark{unknown})
		case d.states[queryUnrecorded]:
			return d.aside(title, total, figure{grouped(len(d.listings)), d.label("Query status not recorded", "查詢狀態未記錄")}, []remark{unknown})
		case d.states[queryFailed]:
			return d.aside(title, total, figure{grouped(len(d.listings)), d.label("No query results", "沒有取得查詢結果")}, []remark{
				{d.label("Query failed. Vulnerabilities could not be checked.", "弱點查詢失敗，還不能確定有沒有弱點。"), leadFont.strong()},
				{d.label("Import the SBOM again to retry. If it keeps failing,\ncheck access to the vulnerability data service.",
					"重新匯入 SBOM 可以再查詢一次。持續失敗時，\n可檢查能不能連到弱點資料服務。"), leadFont},
			})
		}
	}
	figures := []figure{{grouped(d.affected), d.label("With findings", "有弱點")}}
	if d.malicious > 0 {
		name := d.label("Malicious packages", "惡意套件")
		if d.malicious == 1 {
			name = d.label("Malicious package", "惡意套件")
		}
		figures = append(figures, figure{grouped(d.malicious), name})
	}
	recorded := d.states[queried]+d.states[unqueried] > 0
	if recorded || d.states[queryUnrecorded]+d.states[queryFailed] == 0 {
		figures = append(figures,
			figure{grouped(d.states[queried]), d.label("No known vulnerabilities", "未發現已知弱點")},
			figure{grouped(d.states[unqueried]), d.label("Not queried", "未查詢")})
	}
	if n := d.states[queryUnrecorded]; n > 0 {
		figures = append(figures, figure{grouped(n), d.label("Query status not recorded", "查詢狀態未記錄")})
	}
	if n := d.states[queryFailed]; n > 0 {
		figures = append(figures, figure{grouped(n), d.label("No query results", "沒有取得查詢結果")})
	}
	return d.figureSection(title, total, figures)
}

func (d *document) knownExploitation() overviewSection {
	title := d.label("Known exploitation", "已知遭利用")
	source := remark{d.label("Source: U.S. CISA KEV catalog", "依據：美國網路安全暨基礎設施安全局（CISA）的 KEV 目錄"), noteFont}
	undetermined := remark{d.label("Known exploitation could not be determined.", "還不能確定有沒有已知遭利用的弱點。"), leadFont.strong()}
	if d.exploited == 0 && d.checkedKEV == 0 && d.uncheckedKEV == 0 {
		return d.aside(title, "", figure{value: d.label("Not checked", "未比對")}, []remark{undetermined,
			{d.label("The findings have no CVE IDs and cannot be checked.", "弱點都沒有 CVE 編號，無法比對。"), leadFont}, source})
	}
	if d.exploited == 0 && d.uncheckedKEV > 0 {
		if d.source.Status == "" {
			return d.aside(title, "", figure{value: d.label("Not recorded", "未記錄")}, []remark{undetermined,
				{d.label("No record of a check against the U.S. CISA KEV catalog", "沒有記錄是否比對過美國網路安全暨基礎設施安全局（CISA）的 KEV 目錄"), noteFont}})
		}
		return d.aside(title, "", figure{value: d.label("Not checked", "未比對")}, []remark{undetermined,
			{d.label("U.S. CISA KEV catalog not obtained", "沒有取得美國網路安全暨基礎設施安全局（CISA）的 KEV 目錄"), noteFont}})
	}
	value := figure{grouped(d.exploited), d.label("components", "個元件")}
	if d.exploited == 1 {
		value.label = d.label("component", "個元件")
	}
	if d.uncheckedKEV > 0 {
		value.label += d.label(" (at least)", "（至少）")
	}
	return d.aside(title, "", value, append(d.exploitationRemarks(), source))
}

func (d *document) exploitationRemarks() []remark {
	if d.exploited == 0 {
		if d.withoutCVE == 0 {
			text := d.labelf("No known exploitation in the %s components with findings.", "%s 個有弱點的元件，都沒有已知遭利用的弱點。", d.affected)
			if d.affected == 1 {
				text = d.label("No known exploitation in the component with findings.", "這個元件沒有已知遭利用的弱點。")
			}
			return []remark{{text, leadFont.strong()}}
		}
		text := d.labelf("No known exploitation found in the %s components with findings.", "%s 個有弱點的元件，沒有比對到已知遭利用的弱點。", d.affected)
		if d.affected == 1 {
			text = d.label("No known exploitation found in the component with findings.", "這個元件沒有比對到已知遭利用的弱點。")
		}
		return []remark{{text, leadFont.strong()}, d.unmatchable()}
	}
	verb := "have"
	if d.exploited == 1 {
		verb = "has"
	}
	lead := d.labelf("%s of the %s with findings "+verb+" vulnerabilities used in attacks.", "%[2]s 個有弱點的元件中，%[1]s 個元件有弱點已被用來攻擊。", d.exploited, d.affected)
	if d.affected == 1 {
		lead = d.label("This component has vulnerabilities used in attacks.", "這個元件有弱點已被用來攻擊。")
	}
	if d.uncheckedKEV > 0 {
		lead = d.labelf("At least %s of the %s with findings "+verb+" vulnerabilities used in attacks.", "%[2]s 個有弱點的元件中，至少 %[1]s 個元件有弱點已被用來攻擊。", d.exploited, d.affected)
	}
	remarks := []remark{{lead, leadFont.strong()}}
	if d.uncheckedKEV > 0 {
		remarks = append(remarks, remark{d.counted(d.uncheckedKEV, "%s finding was not checked against KEV.",
			"%s findings were not checked against KEV.", "另有 %s 筆弱點沒有比對 KEV。"), leadFont})
	}
	if d.withoutCVE > 0 {
		remarks = append(remarks, d.unmatchable())
	}
	switch len(d.unknownExploit) {
	case 0:
	case 1:
		text := d.labelf("Installed version of %s unknown; it may not be affected.",
			"%s 的安裝版本不明，不能確定實際安裝的版本是否受影響。", brief(d.unknownExploit[0], 60))
		text = d.breakAfter(text, d.label("unknown;", "不明，"), leadFont, pageRight-asideLeft)
		remarks = append(remarks, remark{text, leadFont})
	default:
		remarks = append(remarks, remark{d.labelf("Installed versions of %s of them unknown; they may not be affected.",
			"其中 %s 個元件的安裝版本不明，不能確定實際安裝的版本是否受影響。", len(d.unknownExploit)), leadFont})
	}
	return append(remarks, remark{d.label("This does not mean this project was compromised.", "這不代表這個專案已遭入侵。"), leadFont})
}

func (d *document) unmatchable() remark {
	return remark{d.counted(d.withoutCVE, "%s finding has no CVE ID and cannot be checked.",
		"%s findings have no CVE IDs and cannot be checked.", "另有 %s 筆弱點沒有 CVE 編號，無法比對。"), leadFont}
}

func (d *document) breakAfter(text, pause string, f font, width float64) string {
	before, after, found := strings.Cut(text, pause)
	if !found || strings.TrimSpace(after) == "" || d.measure(text, f) <= width {
		return text
	}
	broken := before + pause + "\n" + strings.TrimSpace(after)
	if len(d.wrap(broken, f, width).lines) > len(d.wrap(text, f, width).lines) {
		return text
	}
	return broken
}

func (d *document) severities() overviewSection {
	levels := []int{severityCritical, severityHigh, severityMedium, severityLow}
	if d.levels[severityNone] > 0 {
		levels = append(levels, severityNone)
	}
	levels = append(levels, severityUnknown)
	const pitch = 26.0
	return overviewSection{
		title:  d.label("Severity", "嚴重程度"),
		side:   d.counted(d.affected, "%s component with findings", "%s components with findings", "%s 個有弱點的元件"),
		height: 35 + pitch*float64(len(levels)-1) + 20,
		draw: func(y float64) {
			widest, most := 0.0, 0
			for _, level := range levels {
				widest = max(widest, d.measure(grouped(d.levels[level]), countFont))
				most = max(most, d.levels[level])
			}
			perComponent := min(40, (pageRight-asideLeft)/float64(max(most, 1)))
			right := figureLeft + figureWidth/6 + widest/2
			for i, level := range levels {
				top := y + 35 + pitch*float64(i)
				d.severityMark(level, 61.5, top+10, 7.5)
				e := d.root.add("P", "")
				d.paragraph(e, d.wrap(d.severityName(level), labelFont, pageWidth).spaced(), 69, top+2.5, 0, labelFont, alignLeft)
				d.paragraph(e, d.wrap(grouped(d.levels[level]), countFont, pageWidth), right-widest, top, widest, countFont, alignRight)
				if d.levels[level] > 0 {
					d.fill(asideLeft, top+5, perComponent*float64(d.levels[level]), 10, theme)
				}
			}
		},
	}
}

func (d *document) severityName(level int) string {
	switch level {
	case severityCritical:
		return d.label("Critical", "重大")
	case severityHigh:
		return d.label("High", "高")
	case severityMedium:
		return d.label("Medium", "中")
	case severityLow:
		return d.label("Low", "低")
	case severityNone:
		return d.label("None", "無")
	default:
		return d.label("Unknown", "未知")
	}
}

func (d *document) fixVersions() overviewSection {
	return d.figureSection(d.label("Fix versions", "修補版本"), "", []figure{
		{grouped(d.fixes[fixRecommended]), d.label("Recommended version", "有建議版本")},
		{grouped(d.fixes[fixListed]), d.label("Listed in advisory only", "只有公告列出的版本")},
		{grouped(d.fixes[fixUnlisted]), d.label("No fix version listed", "公告未列修補版本")},
	})
}

func (d *document) overviewNotes() paragraph {
	first := d.label("Severity uses each component's highest CVSS.", "嚴重程度取每個元件 CVSS 最高的弱點。")
	if d.malicious > 0 {
		if d.maliciousKEV {
			first += d.label(" Known exploitation, severity, and fix versions exclude malicious packages.", "惡意套件不計入已知遭利用、嚴重程度和修補版本。")
		} else {
			first += d.label(" Severity and fix versions exclude malicious packages.", "惡意套件不計入嚴重程度和修補版本。")
		}
	}
	notes := []string{first}
	if n := d.states[unqueried]; n > 0 {
		notes = append(notes, d.counted(n,
			"It is not yet known whether the %s component not queried has vulnerabilities.",
			"It is not yet known whether the %s components not queried have vulnerabilities.",
			"未查詢的 %s 個元件還不能確定有沒有弱點，")+d.labelf(" See page %s for the reasons.", "原因見第 %s 頁。", d.refer(pageUnqueried)))
	}
	if n := d.states[queryUnrecorded]; n > 0 {
		notes = append(notes, d.counted(n,
			"It is not yet known whether the %s component with no recorded query status has vulnerabilities.",
			"It is not yet known whether the %s components with no recorded query status have vulnerabilities.",
			"查詢狀態未記錄的 %s 個元件還不能確定有沒有弱點。"))
	}
	if d.incomplete {
		notes = append(notes, d.incompleteNote())
	}
	return d.wrap(strings.Join(notes, "\n"), noteFont, pageWidth)
}

func (d *document) incompleteNote() string {
	return d.label("The returned findings could not be fully confirmed.", "回傳的弱點紀錄無法完整確認。")
}

func (d *document) catalogMissing() bool {
	return d.uncheckedKEV > 0 && d.source.KEVCheckedAt == nil && d.source.Status != ssbom.QueryStatus("")
}
