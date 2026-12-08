// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
)

func inventoryLicense(raw string) string {
	raw = strings.TrimSpace(raw)
	if strings.EqualFold(raw, "NOASSERTION") {
		return ""
	}
	return raw
}

type inventoryGroup struct {
	name, version       string
	instances, findings int
	licenses, scopes    map[string]int
}

func (d *document) inventoryRows(components []reportComponent) []reportTableRow {
	var groups []*inventoryGroup
	byIdentity := make(map[[2]string]*inventoryGroup)
	for _, c := range components {
		key := [2]string{c.sbom.Name, cmp.Or(c.sbom.ConfirmedInstalledVersion(), c.sbom.Version)}
		g := byIdentity[key]
		if g == nil {
			g = &inventoryGroup{name: key[0], version: key[1], licenses: map[string]int{}, scopes: map[string]int{}}
			byIdentity[key] = g
			groups = append(groups, g)
		}
		g.instances++
		g.findings += len(c.sbom.Vulns)
		g.licenses[cmp.Or(inventoryLicense(c.sbom.Licences), d.label("Not provided", "未提供"))]++
		scope := d.label("Unknown", "未分類")
		switch c.scope {
		case "direct":
			scope = d.label("Direct", "直接")
		case "transitive":
			scope = d.label("Transitive", "間接")
		}
		g.scopes[scope]++
	}
	rows := make([]reportTableRow, 0, len(groups))
	for _, g := range groups {
		name := g.name
		if g.instances > 1 {
			name += fmt.Sprintf(" ×%d", g.instances)
		}
		rows = append(rows, reportTableRow{Cells: []string{name, g.version, inventoryValues(g.scopes), inventoryValues(g.licenses), strconv.Itoa(g.findings)}})
	}
	return rows
}

func inventoryValues(counts map[string]int) string {
	values := slices.Sorted(maps.Keys(counts))
	if len(values) > 1 {
		for i, v := range values {
			values[i] = fmt.Sprintf("%s ×%d", v, counts[v])
		}
	}
	return strings.Join(values, "\n")
}

func (d *document) componentTable(components []reportComponent) {
	title := d.label("Component inventory", "元件清單")
	if len(components) == 0 {
		d.section(title)
		d.write(d.label("No component records.", "沒有元件紀錄"), lineHeight)
		return
	}
	d.reportTable(title, "", []float64{d.width - 120, 36, 24, 42, 18}, []string{
		d.label("Component", "元件"), d.label("Version", "版本"), d.label("Scope", "類型"),
		d.label("License", "授權"), d.label("Findings", "弱點數"),
	}, d.inventoryRows(components), -1)
}
