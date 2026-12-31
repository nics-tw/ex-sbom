// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"
)

type inventoryRow struct {
	name, version      string
	state              queryState
	instances, finding int
	scopes, licences   map[string]int
	mixedFindings      bool
}

func (d *document) inventoryRows() []*inventoryRow {
	type identity struct {
		name, version string
		state         queryState
	}
	var rows []*inventoryRow
	known := map[identity]*inventoryRow{}
	for _, item := range d.listings {
		id := identity{item.component.Name, displayVersion(item.component), item.state}
		row := known[id]
		if row == nil {
			row = &inventoryRow{name: id.name, version: id.version, state: id.state, finding: len(item.component.Vulns), scopes: map[string]int{}, licences: map[string]int{}}
			known[id] = row
			rows = append(rows, row)
		}
		row.instances++
		row.mixedFindings = row.mixedFindings || row.finding != len(item.component.Vulns)
		row.finding = max(row.finding, len(item.component.Vulns))
		row.scopes[d.scopeName(item.scope)]++
		row.licences[cmp.Or(inventoryLicence(item.component.Licences), d.label("Not provided", "未提供"))]++
	}
	return rows
}

func inventoryLicence(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "NOASSERTION") {
		return ""
	}
	return raw
}

func (d *document) scopeName(scope string) string {
	switch scope {
	case "direct":
		return d.label("Direct", "直接")
	case "transitive":
		return d.label("Transitive", "間接")
	default:
		return d.label("Unknown", "未知")
	}
}

func tally(counts map[string]int) string {
	values := slices.Sorted(maps.Keys(counts))
	if len(values) > 1 {
		for i, value := range values {
			values[i] = fmt.Sprintf("%s ×%d", value, counts[value])
		}
	}
	return strings.Join(values, "\n")
}

func (d *document) inventory() {
	letter, title := "B", d.label("Component inventory", "元件清單")
	if len(d.repairs) > 0 {
		letter = "C"
	}
	d.appendixPage(letter, title)
	d.reach(pageInventory)
	heading := d.appendix(letter, title)
	d.sectionTitle(heading)
	d.y += 24
	d.note(d.inventoryNote())
	d.y += 6
	if len(d.listings) == 0 {
		return
	}
	columns := []column{{52, 186, "元件"}, {246, 76, "版本"}, {330, 38, "相依類型"}, {376, 110, "授權"}, {494, 49, "弱點"}}
	if d.language == English {
		columns = []column{{52, 170, "Component"}, {230, 76, "Version"}, {314, 60, "Dependency"}, {382, 92, "License"}, {482, 61, "Findings"}}
	}
	t := d.newTable(d.label("Appendix ", "附錄 ")+letter+" · "+title, columns, d.continuedTitle(heading))
	t.header()
	for _, row := range d.inventoryRows() {
		name := row.name
		if row.instances > 1 {
			name += fmt.Sprintf(" ×%d", row.instances)
		}
		first := d.textCell(name, bodyFont, columns[0].width)
		first.header = true
		t.row([]cell{first,
			d.textCell(cmp.Or(row.version, d.label("Not provided", "未提供")), bodyFont, columns[1].width),
			d.textCell(tally(row.scopes), bodyFont, columns[2].width),
			d.textCell(tally(row.licences), bodyFont, columns[3].width),
			d.findingCount(row, columns[4].width)})
	}
}

func (d *document) inventoryNote() string {
	total := len(d.listings)
	if total == 0 {
		return d.label("No component records.", "沒有元件紀錄。")
	}
	note := d.counted(total, "%s component.", "All %s components, by name.", "全部 %s 個元件，依名稱排列。")
	if d.states[unqueried] > 0 {
		note += d.labelf(" See page %s for why some were not queried.", "未查詢的原因見第 %s 頁。", d.refer(pageUnqueried))
	}
	if d.states[queryUnrecorded] > 0 {
		note += d.label(" \"Not recorded\" means that query status was not recorded during import.", "「狀態未記錄」代表匯入時沒有記錄查詢狀態。")
	}
	return note
}

func (d *document) findingCount(row *inventoryRow, width float64) cell {
	grey := bodyFont.in(muted)
	switch row.state {
	case unqueried:
		return cell{blocks: []block{{text: d.wrap(d.label("Not queried", "未查詢"), bodyFont, pageWidth), font: bodyFont, left: 11, mark: notQueried + 1, markCenter: 3.5, markSize: 7}}}
	case queryFailed:
		return d.textCell(d.label("No results", "沒有結果"), grey, width)
	case queryUnrecorded:
		return d.textCell(d.label("Not recorded", "狀態未記錄"), grey, width)
	}
	if row.finding == 0 {
		return d.textCell(d.label("0", "0 筆"), grey, width)
	}
	text := d.labelf("%s", "%s 筆", row.finding)
	if row.mixedFindings {
		text = d.labelf("Up to %s", "最多 %s 筆", row.finding)
	}
	return d.textCell(text, columnFont, width)
}
