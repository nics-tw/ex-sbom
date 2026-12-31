// SPDX-License-Identifier: MIT

package pdf

import (
	"net/url"
	"regexp"
	"slices"
	"strings"

	"ex-sbom/client/cisa"
	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"
)

const recentLEV = first.RecentLEVMethod

type piece struct {
	gap, height float64
	draw        func(y float64)
	text        paragraph
	font        font
}

func (d *document) descriptions() {
	title := d.label("Vulnerability descriptions", "弱點說明")
	section := d.label("Appendix D", "附錄 D") + " · " + title
	intro := d.wrap(d.descriptionIntro(), bodyFont, pageWidth+3)
	told := map[[2]string]int{}
	entries := func(i, n int) []piece { return d.entry(i, n, told) }
	first := height(entries(0, 0))
	d.y += 40
	if d.PageNo() > d.pages[pageInventory] || d.y+26+intro.height(bodyFont)+8+first > pageBottom {
		d.appendixPage("D", title)
	}
	d.reach(pageDescription)
	d.sectionTitle(d.appendix("D", title))
	d.y += 26
	d.paragraph(d.root.add("P", ""), intro, pageLeft, d.y, 0, bodyFont, alignLeft)
	d.y += intro.height(bodyFont) + 8
	for i, row := range d.repairs {
		for n := range row.findings {
			d.drawEntry(section, title, entries(i, n), row.findings[n].anchor)
			f := row.findings[n]
			key := [2]string{f.ID, f.Details}
			if _, seen := told[key]; !seen && f.ID != "" && f.Details != "" {
				told[key] = d.anchors[f.anchor].page
			}
		}
	}
}

func height(pieces []piece) float64 {
	total := ruleHeight
	for _, p := range pieces {
		total += p.gap + p.height
	}
	return total
}

func (d *document) drawEntry(section, title string, pieces []piece, name string) {
	continued := func() {
		d.newPage(section)
		d.continuedTitle(d.appendix("D", title))()
		d.y += 1
	}
	whole := height(pieces)
	if d.y+whole > pageBottom && (whole <= pageBottom-pageTop-continuedHeight-1 || d.y+80 > pageBottom) {
		continued()
	}
	d.mark(name)
	d.reach(pageDescription + name)
	d.rule(d.y)
	d.y += ruleHeight
	for _, p := range pieces {
		d.y += p.gap
		if p.draw != nil {
			if d.y+p.height > pageBottom {
				continued()
			}
			p.draw(d.y)
			d.y += p.height
			continue
		}
		e := d.root.add("P", "")
		for from := 0; from < len(p.text.lines); {
			rows := min(len(p.text.lines)-from, int((pageBottom-d.y)/p.font.leading))
			if rows <= 0 {
				continued()
				continue
			}
			d.lines(e, p.text, from, from+rows, pageLeft, d.y, 0, p.font, alignLeft)
			d.y += float64(rows) * p.font.leading
			from += rows
		}
	}
}

func (d *document) descriptionIntro() string {
	fixed, listed, advisories := 0, 0, 0
	levels := [severityCritical + 1]int{}
	for _, row := range d.repairs {
		for _, f := range row.findings {
			if f.malicious {
				advisories += row.instances
				continue
			}
			levels[f.level] += row.instances
			switch {
			case row.fix == fixRecommended && f.fixed:
				fixed += row.instances
			case len(f.listed) > 0:
				listed += row.instances
			}
		}
	}
	excerpts := d.label(". Descriptions are excerpts from the original advisories.", "。說明節錄自公告原文。")
	if d.onlyMalicious() {
		order := ""
		if d.findings > 1 {
			order = d.label(", in the same order as Advisory details", "，順序和公告明細相同")
		}
		return d.counted(d.findings, "%s advisory", "%s advisories", "共 %s 筆公告") + order + excerpts
	}
	findings := d.findings - advisories
	text := d.counted(findings, "%s finding", "%s findings", "共 %s 筆弱點")
	if advisories > 0 {
		text += d.counted(advisories, " and %s malicious package advisory", " and %s malicious package advisories", "和 %s 筆惡意套件公告")
	}
	if d.findings > 1 {
		text += d.label(", in the same order as Vulnerability details", "，順序和弱點明細相同")
	}
	severities, fixes := []string{}, []string{}
	for _, level := range []int{severityCritical, severityHigh, severityMedium, severityLow, severityNone, severityUnknown} {
		if level != severityNone || levels[level] > 0 {
			severities = append(severities, d.severityName(level)+" "+grouped(levels[level]))
		}
	}
	for _, group := range []struct {
		label string
		count int
	}{
		{d.label("fixed by the recommended version", "建議版本可修補"), fixed},
		{d.label("listed in advisory only", "只有公告列出的版本"), listed},
		{d.label("none listed", "公告未列"), findings - fixed - listed},
	} {
		if group.count > 0 {
			fixes = append(fixes, group.label+" "+grouped(group.count))
		}
	}
	comma := d.label(", ", "、")
	return text + excerpts + "\n" + d.label("Severity: ", "嚴重程度：") + strings.Join(severities, comma) +
		"\n" + d.label("Fix versions: ", "修補版本：") + strings.Join(fixes, comma)
}

func (d *document) entry(i, n int, told map[[2]string]int) []piece {
	row := d.repairs[i]
	f := row.findings[n]
	grey := bodyFont.in(muted)
	id := f.ID
	if id == "" {
		id = d.label("No identifier", "沒有編號")
	}
	name := d.wrap(id, entryFont, pageWidth)
	facts := joinNonEmpty(" ", row.name, row.version) + " · " + d.labelf("Order %s", "順位 %s", i+1)
	if row.instances > 1 {
		facts += " · " + d.labelf("%s components", "共 %s 個元件", row.instances)
	}
	about := d.wrap(facts, grey, pageWidth)
	pieces := []piece{}
	if len(name.lines) == 1 && len(about.lines) == 1 && name.width()+8+about.width() <= pageWidth {
		pieces = append(pieces, piece{gap: 8, height: 16, draw: func(y float64) {
			d.paragraph(d.root.add("H3", ""), name, pageLeft, y, 0, entryFont, alignLeft)
			d.paragraph(d.root.add("P", ""), about, pageLeft+name.width()+8, y+1.5, 0, grey, alignLeft)
		}})
	} else {
		pieces = append(pieces, piece{gap: 8, text: name, font: entryFont, height: name.height(entryFont)},
			piece{gap: 1, text: about, font: grey, height: about.height(grey)})
	}
	gap := 3.0
	if summary := advisoryText(f.Summary); summary != "" {
		p := d.wrap(summary, bodyFont, pageWidth)
		pieces = append(pieces, piece{gap: gap, text: p, font: bodyFont, height: p.height(bodyFont)})
		gap = 4.21
	}
	pieces = append(pieces, d.scores(row, f, gap)...)
	if excerpt := d.excerpt(f, told); excerpt != "" {
		p := d.wrap(excerpt, bodyFont, pageWidth)
		pieces = append(pieces, piece{gap: 4.22, text: p, font: bodyFont, height: p.height(bodyFont)})
	}
	return append(pieces, d.references(f)...)
}

func (d *document) excerpt(f finding, told map[[2]string]int) string {
	excerpt := advisoryText(f.Details)
	if page, seen := told[[2]string{f.ID, f.Details}]; seen && excerpt != "" {
		return d.labelf("Same description as on page %s.", "說明同前，見第 %s 頁。", page)
	}
	return excerpt
}

type segment struct {
	text string
	font font
	mark int
}

func (d *document) scores(row repair, f finding, gap float64) []piece {
	const spacing, markSpace = 12.0, 10.29
	var pieces []piece
	var line []segment
	used := 0.0
	flush := func() {
		if len(line) == 0 {
			return
		}
		segments := line
		pieces = append(pieces, piece{gap: gap, height: bodyFont.leading, draw: func(y float64) {
			e, x := d.root.add("P", ""), pageLeft
			for i, s := range segments {
				if s.mark > 0 {
					d.severityMark(s.mark-1, x+3.75, y+6.5, 7)
					x += markSpace
				}
				p := d.wrap(s.text, s.font, pageWidth)
				if i+1 < len(segments) {
					p = p.spaced()
				}
				d.paragraph(e, p, x, y, 0, s.font, alignLeft)
				x += p.width() + spacing
			}
		}})
		line, used, gap = nil, 0, 0
	}
	for _, s := range d.scoreSegments(row, f) {
		width := d.measure(s.text, s.font)
		if s.mark > 0 {
			width += markSpace
		}
		if width > pageWidth {
			flush()
			p := d.wrap(s.text, s.font, pageWidth)
			pieces = append(pieces, piece{gap: gap, text: p, font: s.font, height: p.height(s.font)})
			gap = 0
			continue
		}
		if used > 0 && used+width > pageWidth {
			flush()
		}
		line = append(line, s)
		used += width + spacing
	}
	flush()
	return pieces
}

func (d *document) scoreSegments(row repair, f finding) []segment {
	fix := segment{text: d.label("Fix version: ", "修補版本：") + d.describedFix(row, f), font: bodyFont}
	if f.malicious {
		return []segment{{text: d.label("Malicious package advisory", "惡意套件公告"), font: bodyFont}, fix}
	}
	version := "CVSS"
	if f.CVSSVersion != "" {
		version += " v" + strings.TrimPrefix(f.CVSSVersion, "v")
	}
	score := d.severityName(f.level)
	if f.level != severityUnknown {
		score += " " + f.CVSSScore
	}
	segments := []segment{{text: version, font: bodyFont.in(muted)}, {text: score, font: bodyFont, mark: f.level + 1}}
	if !f.hasCVE {
		return append(segments, segment{text: d.label("No CVE ID; cannot be checked against EPSS or KEV", "沒有 CVE 編號，無法比對 EPSS 和 KEV"), font: bodyFont}, fix)
	}
	listed := ""
	switch f.kev {
	case ssbom.KEVListed:
		listed = d.label("listed in KEV", "已列入 KEV")
		if _, ids := f.KEVEvidence(); len(ids) > 1 || ids[0] != f.ID {
			listed += d.label(" (", "（") + strings.Join(ids, d.label(", ", "、")) + d.label(")", "）")
		}
	case ssbom.KEVUnlisted:
		listed = d.label("not listed in KEV", "未列入 KEV")
	default:
		listed = d.label("KEV not checked", "KEV 未比對")
		if d.catalogMissing() {
			listed = d.label("KEV not obtained", "KEV 未取得")
		}
	}
	epss := d.epss(f)
	if d.language == English {
		epss = strings.ToUpper(epss[:1]) + epss[1:]
	}
	return append(segments, segment{text: epss + d.label(", ", "，") + listed, font: bodyFont}, segment{text: d.lev(f), font: bodyFont}, fix)
}

func (d *document) lev(f finding) string {
	if d.source.LEVDisabled() {
		return d.label("LEV not enabled", "LEV 未啟用")
	}
	value, ok := f.VerifiedLEV()
	if !ok {
		return d.label("No LEV data", "沒有 LEV 資料")
	}
	text := "LEV " + d.probability(value, f.LEVPartial)
	if f.LEVCVE != "" && f.LEVCVE != f.ID {
		text += d.labelf(" (%s)", "（%s）", f.LEVCVE)
	}
	return text
}

func (d *document) describedFix(row repair, f finding) string {
	listed := strings.Join(f.listed, d.label(", ", "、"))
	if row.fix == fixRecommended && f.fixed {
		text := d.label("recommended version ", "建議版本 ") + row.fixVersion
		if listed != "" && !slices.Equal(f.listed, []string{row.fixVersion}) {
			text += d.label("; advisory lists ", "；公告列出 ") + listed
		}
		return text
	}
	if listed == "" {
		if text := d.withoutListedFix(row, f); d.language == TraditionalChinese {
			return text
		} else if row.fix == fixListed && f.fixed || len(f.FixVersions) > 0 {
			return strings.ToLower(text[:1]) + text[1:]
		}
		return "none listed"
	}
	return d.label("advisory lists ", "公告列出 ") + listed
}

func (d *document) references(f finding) []piece {
	grey, blue := bodyFont.in(muted), bodyFont.in(theme)
	advisory := osvID(f.Vuln)
	var aliases []string
	if advisory != "" && advisory != f.ID {
		aliases = append(aliases, advisory)
	}
	for _, alias := range f.Aliases {
		if alias != advisory && alias != f.ID && alias != "" {
			aliases = append(aliases, alias)
		}
	}
	published := ""
	if date, _, _ := strings.Cut(f.Published, "T"); date != "" {
		published = d.label("Published ", "公告日期 ") + date
	}
	meta := d.wrap(joinNonEmpty(" · ", strings.Join(aliases, d.label(", ", "、")), published), grey, pageWidth)
	open := d.wrap(d.label("Open original advisory", "開啟原始公告"), blue, pageWidth)
	address := advisoryAddress(advisory)
	target := link{url: address, description: d.label("Open original advisory ", "開啟原始公告 ") + advisory}
	const after = 8.0
	if len(meta.lines) > 1 || meta.width()+12+open.width() > pageWidth {
		pieces := []piece{{gap: 3, text: meta, font: grey, height: meta.height(grey)}}
		if address == "" {
			return append(pieces, piece{height: after, draw: func(float64) {}})
		}
		return append(pieces, piece{height: bodyFont.leading + after, draw: func(y float64) {
			d.linked(d.root.add("P", ""), open, 0, 1, pageLeft, y, blue, target)
		}})
	}
	if meta.width() == 0 && address == "" {
		return []piece{{height: after, draw: func(float64) {}}}
	}
	if meta.width() > 0 && address != "" {
		meta = meta.spaced()
	}
	return []piece{{gap: 3, height: bodyFont.leading + after, draw: func(y float64) {
		e, x := d.root.add("P", ""), pageLeft
		if meta.width() > 0 {
			d.paragraph(e, meta, x, y, 0, grey, alignLeft)
			x += meta.width() + 12
		}
		if address != "" {
			d.linked(e, open, 0, 1, x, y, blue, target)
		}
	}}}
}

// osv.dev documents page addresses by record ID only: https://google.github.io/osv.dev/faq
func osvID(v ssbom.Vuln) string {
	if v.RepairEvidence != nil && v.RepairEvidence.AdvisoryID != "" {
		return v.RepairEvidence.AdvisoryID
	}
	if !cisa.IsCVE(v.ID) {
		return v.ID
	}
	native := ""
	for _, alias := range v.Aliases {
		if strings.HasPrefix(alias, "GHSA-") {
			return alias
		}
		if native == "" && !cisa.IsCVE(alias) {
			native = alias
		}
	}
	if native != "" {
		return native
	}
	return v.ID
}

var advisoryIdentifier = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*[-:][A-Za-z0-9._:-]+$`)

func advisoryAddress(id string) string {
	if !advisoryIdentifier.MatchString(id) {
		return ""
	}
	return "https://osv.dev/vulnerability/" + url.PathEscape(id)
}
