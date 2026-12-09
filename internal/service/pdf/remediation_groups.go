// SPDX-License-Identifier: MIT

package pdf

import (
	"fmt"
	"reflect"
	"strings"

	ssbom "ex-sbom/internal/service/sbom"
)

type remediationGroup struct {
	ssbom.ComponentAssessment
	keys        []string
	title       string
	distinguish bool
}

// Group adjacent identical work without changing the original assessment order or totals.
func (d *document) remediationGroups(entries []ssbom.ComponentAssessment, bom ssbom.FormattedSBOM, levels map[string]int) []remediationGroup {
	var groups []remediationGroup
	totals := make(map[[2]string]int)
	for _, entry := range entries {
		component := bom.ComponentInfo[entry.Key]
		identity := [2]string{component.Name, entry.Version}
		totals[identity]++
		if len(groups) > 0 {
			last := &groups[len(groups)-1]
			if sameRemediation(*last, entry, bom, levels) {
				last.keys = append(last.keys, entry.Key)
				last.CumulativeCovered = entry.CumulativeCovered
				last.CumulativeFullyCoveredCVEs = entry.CumulativeFullyCoveredCVEs
				last.RemainingUrgent = entry.RemainingUrgent
				continue
			}
		}
		entry.Name = component.Name
		groups = append(groups, remediationGroup{ComponentAssessment: entry, keys: []string{entry.Key}})
	}
	seen := make(map[[2]string]int)
	for i := range groups {
		g := &groups[i]
		identity := [2]string{g.Name, g.Version}
		g.distinguish = totals[identity] > len(g.keys)
		name := g.Name
		if name == "" {
			name = d.label("Unnamed component", "未具名元件")
		}
		g.title = strings.TrimSpace(name + " " + g.Version)
		switch {
		case len(g.keys) > 1 && len(g.keys) < totals[identity]:
			g.title += fmt.Sprintf(d.label(" (instances %d–%d)", "（第 %d–%d 個元件）"), seen[identity]+1, seen[identity]+len(g.keys))
		case len(g.keys) > 1:
			g.title += fmt.Sprintf(d.label(" (%d instances)", "（共 %d 個元件）"), len(g.keys))
		case totals[identity] > 1:
			g.title += fmt.Sprintf(d.label(" (instance %d)", "（第 %d 個元件）"), seen[identity]+1)
		}
		seen[identity] += len(g.keys)
	}
	return groups
}

func sameRemediation(group remediationGroup, entry ssbom.ComponentAssessment, bom ssbom.FormattedSBOM, levels map[string]int) bool {
	a, b := bom.ComponentInfo[group.Key], bom.ComponentInfo[entry.Key]
	levelA, knownA := levels[group.Key]
	levelB, knownB := levels[entry.Key]
	return a.Name != "" && a.Name == b.Name && group.Version == entry.Version && group.Upgrade == entry.Upgrade &&
		group.Package == entry.Package && group.Ecosystem == entry.Ecosystem &&
		group.Driver.Priority == entry.Driver.Priority && knownA == knownB && levelA == levelB &&
		reflect.DeepEqual(a.InstalledVersion, b.InstalledVersion) && reflect.DeepEqual(a.Vulns, b.Vulns)
}
