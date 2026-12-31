// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"

	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) coverage() {
	letter, title := "A", d.label("Query coverage and limitations", "查詢範圍與限制")
	section := d.label("Appendix ", "附錄 ") + letter + " · " + title
	if len(d.repairs) > 0 {
		letter = "B"
		section = d.label("Appendix ", "附錄 ") + letter + " · " + title
		d.appendixPage(letter, title)
	}
	d.reach(pageCoverage)
	d.sectionTitle(d.appendix(letter, title))
	d.y += 31
	d.subheading(d.label("Query coverage and data sources", "查詢範圍與資料來源"))
	d.y += 22
	d.facts(section, d.dataSources(), 182)

	d.y += 13
	d.subheading(d.label("Limitations", "使用限制"))
	d.y += 22
	limits := d.root.add("L", "/A <</O /List /ListNumbering /Disc>> ")
	for _, limit := range d.limitations() {
		p := d.wrap(limit, bodyFont, pageWidth-13)
		item := limits.add("LI", "")
		d.say(item.add("Lbl", ""), "·", 48.5, d.y, bodyFont)
		d.paragraph(item.add("LBody", ""), p, pageLeft+13, d.y, 0, bodyFont, alignLeft)
		d.y += p.height(bodyFont) + 6
	}
	d.unqueriedComponents(section)
}

func (d *document) limitations() []string {
	limits := []string{
		d.label("Only published vulnerabilities that are in OSV can be found.", "只查得到已公開、而且 OSV 有收錄的弱點。"),
		d.label("Only components listed in the SBOM are covered. Use of the affected features was not analyzed.", "只涵蓋 SBOM 記載的元件，未分析是否用到受影響的功能。"),
	}
	if d.incomplete {
		limits = append(limits, d.incompleteNote())
	}
	if d.substituted {
		limits = append(limits, d.label("Characters the report font lacks are shown as code points, such as [U+1F9EA]. Copying and searching use the original characters.",
			"報告字型沒有的字元以碼位顯示，例如 [U+1F9EA]。複製和搜尋時仍是原本的字元。"))
	}
	return limits
}

func (d *document) dataSources() [][2]string {
	unrecorded := d.label("Not recorded", "未記錄")
	specification := ""
	if d.source.Specification != "" {
		specification = d.label(" (", "（") + d.source.Specification + d.label(")", "）")
	}
	file := unrecorded
	if d.source.FileName+specification != "" {
		file = d.source.FileName + specification
	}
	return [][2]string{
		{d.label("Query coverage", "查詢範圍"), d.queryCoverage()},
		{d.label("Vulnerability data", "弱點資料"), d.vulnerabilitySource()},
		{"EPSS", d.evidence(d.epssSource)},
		{"KEV", d.evidence(d.kevSource)},
		{"LEV", d.evidence(d.levSource)},
		{d.label("Source file", "來源檔案"), file},
		{d.label("Source file SHA-256", "來源檔案 SHA-256"), cmp.Or(d.source.FileSHA256, unrecorded)},
		{d.label("Report generated at", "報告產製時間"), d.utc(d.report.GeneratedAt)},
	}
}

func (d *document) queryCoverage() string {
	total := len(d.listings)
	text := d.counted(total, "%s component: ", "%s components: ", "%s 個元件：")
	if total > 0 && d.states[queryFailed] == total {
		return text + d.label("no query results for any of them", "都沒有取得查詢結果")
	}
	text += d.labelf("%s queried, %s not queried", "%s 個已查詢，%s 個未查詢", d.states[queried]+d.affected+d.malicious, d.states[unqueried])
	if n := d.states[queryFailed]; n > 0 {
		text += d.labelf(", %s with no results", "，%s 個沒有取得查詢結果", n)
	}
	if n := d.states[queryUnrecorded]; n > 0 {
		text += d.labelf(", %s with no recorded status", "，%s 個狀態未記錄", n)
	}
	return text
}

func (d *document) vulnerabilitySource() string {
	switch d.source.Status {
	case ssbom.QueryNotRun:
		return d.label("No vulnerability query was performed", "未執行弱點查詢")
	case ssbom.QueryFailed:
		return d.label("OSV, query failed", "OSV，查詢失敗")
	}
	if d.source.QueriedAt == nil {
		return d.label("OSV, query time not recorded", "OSV，查詢時間未記錄")
	}
	return d.label("OSV, queried at ", "OSV，查詢時間 ") + d.utc(*d.source.QueriedAt)
}

func (d *document) evidence(source func() string) string {
	if len(d.repairs) > 0 {
		return source()
	}
	switch {
	case d.source.Status == ssbom.QueryFailed:
		return d.label("No query results; not checked", "沒有查詢結果，未比對")
	case d.source.Status == ssbom.QueryNotRun || len(d.listings) > 0 && d.states[unqueried] == len(d.listings):
		return d.label("No vulnerability query was performed", "未執行弱點查詢")
	case d.source.Status == "":
		return d.label("Not recorded", "未記錄")
	default:
		return d.label("No known vulnerabilities found; not needed", "未發現已知弱點，不需比對")
	}
}

func (d *document) notObtained() string {
	if d.source.Status == "" {
		return d.label("Not recorded", "未記錄")
	}
	return d.label("Not obtained", "未取得")
}

func (d *document) checkedCVEs() bool {
	return d.checkedKEV+d.uncheckedKEV > 0
}

func (d *document) noCVEs() string {
	return d.label("The findings have no CVE IDs and cannot be checked", "弱點都沒有 CVE 編號，無法比對")
}

func (d *document) eachFinding(visit func(finding)) {
	for _, row := range d.repairs {
		for _, f := range row.findings {
			visit(f)
		}
	}
}

func (d *document) epssSource() string {
	first, last := "", ""
	d.eachFinding(func(f finding) {
		if f.EPSS != "" && f.EPSSDate != "" {
			if first == "" || f.EPSSDate < first {
				first = f.EPSSDate
			}
			last = max(last, f.EPSSDate)
		}
	})
	switch {
	case first == "" && !d.checkedCVEs():
		return d.noCVEs()
	case first == "":
		return d.notObtained()
	case first != last:
		return d.labelf("FIRST, data dates %s to %s", "FIRST，資料日期 %s 至 %s", first, last)
	default:
		return d.label("FIRST, data date ", "FIRST，資料日期 ") + first
	}
}

func (d *document) kevSource() string {
	switch {
	case d.source.KEVCheckedAt == nil && !d.checkedCVEs():
		return d.noCVEs()
	case d.source.KEVCheckedAt == nil:
		return d.notObtained()
	case d.source.KEVCatalogVersion == "":
		return d.label("CISA catalog obtained at ", "CISA 目錄，取得時間 ") + d.utc(*d.source.KEVCheckedAt)
	default:
		return d.label("CISA catalog version ", "CISA 目錄版本 ") + d.source.KEVCatalogVersion
	}
}

func (d *document) levSource() string {
	if d.source.LEVDisabled() {
		return d.label("Not enabled", "未啟用")
	}
	from, to, recent := "", "", true
	d.eachFinding(func(f finding) {
		if _, ok := f.VerifiedLEV(); ok && f.LEVFirst != "" && f.LEVAsOf != "" {
			if from == "" || f.LEVFirst < from {
				from = f.LEVFirst
			}
			to = max(to, f.LEVAsOf)
			recent = recent && f.LEVMethod == recentLEV
		}
	})
	switch {
	case from == "" && !d.checkedCVEs():
		return d.noCVEs()
	case from == "":
		return d.notObtained()
	}
	text := d.labelf("Data period %s to %s", "資料期間 %s 至 %s", from, to)
	if recent {
		text += d.label(" (last 30 days)", "（近 30 天）")
	}
	return text
}

func (d *document) unqueriedComponents(section string) {
	n := d.states[unqueried]
	if n == 0 {
		return
	}
	d.y += 7
	explanation := d.label("Components without a purl or version can be queried after you add it and import the SBOM again. In-house components may still have no results.",
		"缺 purl 或版本的元件，補上並重新匯入後可以查詢；自行開發的元件可能仍查不到。")
	if n < len(d.listings) {
		explanation = d.counted(n,
			"This component is not included in finding counts, and it is unknown whether it has vulnerabilities. ",
			"These %s components are not included in finding counts, and it is unknown whether they have vulnerabilities. ",
			"這 %s 個元件不計入弱點數量，也無法確定有沒有弱點。") + explanation
	}
	columns := []column{{52, 132, "元件"}, {192, 56, "版本"}, {256, 142, "未查詢的原因"}, {406, 137, "補正方式"}}
	if d.language == English {
		columns = []column{{52, 126, "Component"}, {186, 60, "Version"}, {254, 156, "Reason"}, {418, 125, "How to resolve"}}
	}
	lead := 22 + d.wrap(explanation, bodyFont, pageWidth).height(bodyFont) + 6
	if d.y+lead+headerHeight+40 > pageBottom {
		d.newPage(section)
	}
	d.reach(pageUnqueried)
	title := d.label("Components not queried", "未查詢的元件")
	d.subheading(title)
	d.y += 22
	d.note(explanation)
	d.y += 6
	t := d.newTable(section, columns, d.continuedTitle(title))
	t.header()
	for _, item := range d.listings {
		if item.state != unqueried {
			continue
		}
		reason, remedy := d.unqueriedReason(item.component.QueryReason)
		name := d.textCell(item.component.Name, columnFont, columns[0].width)
		name.header = true
		t.row([]cell{name,
			d.textCell(cmp.Or(displayVersion(item.component), d.label("Not provided", "未提供")), bodyFont, columns[1].width),
			d.textCell(reason, bodyFont, columns[2].width), d.textCell(remedy, bodyFont, columns[3].width)})
	}
}

func displayVersion(component ssbom.Component) string {
	return cmp.Or(component.ConfirmedInstalledVersion(), component.EffectiveVersion, component.Version)
}

func (d *document) unqueriedReason(reason string) (string, string) {
	switch reason {
	case ssbom.QueryReasonMissingPURL:
		return d.label("No package URL (purl) in SBOM", "SBOM 未提供套件識別碼（purl）"), d.label("Add the purl", "補上 purl")
	case ssbom.QueryReasonInvalidPURL:
		return d.label("The package URL (purl) cannot be parsed", "套件識別碼（purl）格式無法解析"), d.label("Correct the purl", "修正 purl")
	case ssbom.QueryReasonMissingVersion:
		return d.label("No version in SBOM", "SBOM 未提供版本"), d.label("Add the version", "補上版本")
	case ssbom.QueryReasonUnsupportedEcosystem:
		return d.label("Package type is not in an ecosystem that can be queried", "套件類型不在可查詢的生態系內"), d.label("Type not currently supported", "目前不支援這個類型")
	case ssbom.QueryReasonNotQueried:
		return d.label("Not included in the query results", "查詢結果未包含此元件"), d.label("Import the SBOM again", "重新匯入 SBOM")
	default:
		return d.label("Not recorded", "未記錄"), d.label("Import the SBOM again", "重新匯入 SBOM")
	}
}
