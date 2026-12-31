// SPDX-License-Identifier: MIT

package pdf

import (
	"fmt"

	ssbom "ex-sbom/internal/service/sbom"
)

func (d *document) appendix(letter, title string) string {
	return d.label("Appendix "+letter+": ", "附錄 "+letter+"：") + title
}

func (d *document) appendixPage(letter, title string) {
	d.newPage(d.label("Appendix "+letter, "附錄 "+letter) + " · " + title)
}

func (d *document) subheading(title string) {
	d.paragraph(d.root.add("H3", ""), d.wrap(title, headingFont, pageWidth), pageLeft, d.y, 0, headingFont, alignLeft)
}

func (d *document) method() {
	title := d.label("How to read this report", "怎麼讀這份報告")
	d.appendixPage("A", title)
	d.reach(pageMethod)
	d.sectionTitle(d.appendix("A", title))
	d.y += 31
	pointer := d.labelf("B: Query coverage and limitations, page %s. C: Component inventory, page %s. D: Vulnerability descriptions, page %s.",
		"附錄 B 查詢範圍與限制在第 %s 頁，附錄 C 元件清單在第 %s 頁，附錄 D 弱點說明在第 %s 頁。",
		d.refer(pageCoverage), d.refer(pageInventory), d.refer(pageDescription))
	grey := bodyFont.in(muted)
	p := d.wrap(pointer, grey, pageWidth)
	d.paragraph(d.root.add("P", ""), p, pageLeft, d.y, 0, grey, alignLeft)
	d.y += p.height(grey) + 13

	d.priorityRules()
	d.y += 13
	d.subheading(d.label("How recommended versions are chosen", "建議版本怎麼選"))
	d.y += 22
	left := 130.0
	if d.language == English {
		left = 164
	}
	section := d.label("Appendix A", "附錄 A") + " · " + title
	d.facts(section, d.versionRules(), left)
	d.y += 13
	d.subheading(d.label("Terms", "名詞說明"))
	d.y += 22
	d.facts(section, d.terms(), left)
}

func (d *document) priorityRules() {
	d.subheading(d.label("How priorities are set", "處理等級怎麼判定"))
	d.y += 22
	d.note(fmt.Sprintf(d.label(
		"Each finding has two numbers: CVSS for how severe it is, and the exploitation signal for how likely it is to be exploited.\n"+
			"CVSS %.1f or higher, or an exploitation signal of %.0f%% or higher, meets the threshold.\n"+
			"The first match from the top applies. A component takes the priority of its highest-ranked finding.",
		"每筆弱點看兩個數字：CVSS 代表有多嚴重，綜合利用指標代表被用來攻擊的可能性。\n"+
			"CVSS %.1f 以上、綜合利用指標 %.0f%% 以上，就是達到門檻。\n"+
			"等級由上往下比對，採用第一個符合的。元件有多筆弱點時，以等級最高的那筆為準。"), ssbom.CVSSThreshold, ssbom.RemediationThreshold*100))
	d.y += 6

	columns := []column{{52, 88, "處理等級"}, {148, 395, "條件（ex-sbom 排序規則 v" + ssbom.RemediationPolicyVersion + "）"}}
	if d.language == English {
		columns = []column{{52, 122, "Priority"}, {182, 365, "Condition (ex-sbom ranking rules v" + ssbom.RemediationPolicyVersion + ")"}}
	}
	t := d.newTable("", columns, func() {})
	t.padding = 4.75
	t.header()
	for _, rule := range []struct {
		priority ssbom.RemediationPriority
		en, zh   string
	}{
		{ssbom.RemediationUrgent, "In KEV or malicious, and the installed version is known", "已列入 KEV 或是惡意套件，而且知道安裝版本"},
		{ssbom.RemediationElevated, "In KEV or malicious, but the installed version is unknown; or both meet the threshold",
			"已列入 KEV 或是惡意套件，但不知道安裝版本；或是兩個數字都達到門檻"},
		{ssbom.RemediationAttention, "Only one number meets the threshold", "只有一個數字達到門檻"},
		{ssbom.RemediationReview, "Neither number meets the threshold, but data is incomplete: CVSS, EPSS, KEV, or LEV is missing, or LEV covers only the last 30 days",
			"沒有數字達到門檻，但資料不齊：缺少 CVSS、EPSS、KEV 或 LEV，或 LEV 只涵蓋近 30 天"},
		{ssbom.RemediationRoutine, "Data is complete, and both numbers are below the threshold", "資料齊全，兩個數字都低於門檻"},
	} {
		condition := d.textCell(d.label(rule.en, rule.zh), bodyFont, columns[1].width)
		t.padding = 4.75
		if len(condition.blocks[0].text.lines) > 1 {
			t.padding = cellPadding
		}
		style := columnFont
		if rule.priority == ssbom.RemediationUrgent {
			style = style.in(alarm)
		}
		name := cell{header: true, blocks: []block{{
			text: d.wrap(d.priorityName(rule.priority), style, pageWidth), font: style, left: 34.5,
			top: (condition.height() - style.leading) / 2,
		}}}
		scaleTop := d.y + (t.rowHeight([]cell{condition})-ruleHeight-9)/2
		d.priorityScale(rule.priority, 52, scaleTop)
		t.row([]cell{name, condition})
	}
	d.y += 6
	d.note(d.label(
		"Within a priority, findings in KEV come first, then malicious packages. The rest are sorted by exploitation signal, then CVSS, from high to low. \"Not enough data\" sorts by CVSS first.",
		"同一等級內，已列入 KEV 的排最前面，接著是惡意套件，其餘依綜合利用指標、CVSS 由高到低。「資料不足」先比 CVSS。"))
}

func (d *document) versionRules() [][2]string {
	threshold := fmt.Sprintf("%.1f", ssbom.CVSSThreshold)
	return [][2]string{
		{d.label("Recommended version", "建議版本"), d.label(
			"The lowest stable fix in advisories with the same major version (0.x: same minor).",
			"從公告列出的修補版本中，選不用換主版的最低穩定版本（0.x 則是不用換次版）。")},
		{d.label("Selection method", "選擇方式"), d.label(
			"First, a version that fixes all findings. If there is none but some findings have CVSS "+threshold+" or higher, a version that fixes those and any findings with no score.",
			"先找能修補全部弱點的版本。找不到時，如果元件有 CVSS "+threshold+" 以上的弱點，就改找能修補這些弱點和未評分弱點的版本。")},
		{d.label("None recommended", "沒有建議版本"), d.label(
			"Either no version qualifies, the installed version is unknown, or the package is not from npm, Go, or crates.io. If an advisory lists a fix version, the table shows it, not in bold.",
			"可能是找不到符合上面條件的版本、不知道安裝版本，或套件不屬於 npm、Go、crates.io。公告有列修補版本時，表格會改列那個版本，不加粗。")},
		{d.label("In advisory", "公告列出"), d.label(
			"The fix version in the advisory. It may be a new major version, or fix only some findings.",
			"公告寫的修補版本。可能要換主版，也可能只修補一部分弱點。")},
		{d.label("N left", "還剩 N 筆"), d.label(
			"Findings still not fixed after the update. \"Max\" is the highest severity among them.",
			"更新到該版本後，還沒修補的弱點筆數。「最高」是這些弱點中最高的嚴重程度。")},
	}
}

func (d *document) terms() [][2]string {
	return [][2]string{
		{"CVSS", d.label(
			"Severity from 0 to 10: Low 0.1+, Medium 4.0+, High 7.0+, Critical 9.0+. Uses the advisory's highest score. If it has no overall score, uses the package's, then the scanner's.",
			"弱點的嚴重程度，0 到 10 分：低 0.1 以上、中 4.0 以上、高 7.0 以上、重大 9.0 以上。公告有多個分數時取最高的；公告沒有整體分數時，依序改用該套件的分數、掃描器查到的最高分。")},
		{d.label("Unknown", "未知"), d.label("No CVSS score. A component is marked \"Unknown\" when none of its findings has a score.", "沒有 CVSS 分數。元件標「未知」，代表它的弱點都沒有分數。")},
		{d.label("Or higher", "可能更高"), d.label("Some findings have no score, so the actual severity may be higher than shown.", "元件有部分弱點沒有分數，實際的嚴重程度可能比標示的高。")},
		{"EPSS", d.label("Estimated probability of exploitation in the next 30 days.", "未來 30 天內被用來攻擊的估計機率。")},
		{"KEV", d.label(
			"Known Exploited Vulnerabilities catalog, published by the U.S. Cybersecurity and Infrastructure Security Agency (CISA). Listed items are marked \"Known exploitation\".",
			"已知遭利用弱點目錄，由美國網路安全暨基礎設施安全局（CISA）發布。列入就標示「已知遭利用」。")},
		{"LEV", d.label(
			"Minimum probability of past exploitation, estimated from past EPSS scores. Based on NIST CSWP 41 (U.S.). Data period: Appendix B.",
			"曾經被用來攻擊的機率至少有多高，從過去的 EPSS 推估。參考美國 NIST CSWP 41，期間見附錄 B。")},
		{d.label("Exploitation signal", "綜合利用指標"), d.label(
			"The highest of EPSS, KEV, and LEV. A finding in KEV counts as 100%.",
			"EPSS、KEV、LEV 中最高的值。列入 KEV 就是 100%。")},
		{d.label("Parent", "由 X 帶入"), d.label(
			"The component that uses this one and brings it in as a transitive dependency. A component with no parent is a direct dependency.",
			"元件 X 用到它，所以一起帶進來，屬於間接相依。沒有其他元件用到的，是直接相依。")},
	}
}
