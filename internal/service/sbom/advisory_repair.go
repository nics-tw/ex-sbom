// SPDX-License-Identifier: MIT

package ssbom

import (
	"cmp"
	"slices"

	"github.com/google/osv-scalibr/semantic"
)

type AdvisoryRepair struct {
	Version string
	Fixes   []bool
}

func (component Component) AdvisoryRepair() AdvisoryRepair {
	compare := component.versionOrder()
	var candidates []string
	listed := make([][]string, len(component.Vulns))
	for i, finding := range component.Vulns {
		listed[i] = component.ListedFixes(finding)
		candidates = append(candidates, listed[i]...)
	}
	slices.SortFunc(candidates, compare)
	var best AdvisoryRepair
	most := 0
	for _, candidate := range slices.Compact(candidates) {
		fixes, count := make([]bool, len(component.Vulns)), 0
		for i, finding := range component.Vulns {
			if fixedBy(finding, listed[i], candidate, compare) {
				fixes[i] = true
				count++
			}
		}
		if count > most {
			best, most = AdvisoryRepair{Version: candidate, Fixes: fixes}, count
		}
	}
	return best
}

func (component Component) ListedFixes(finding Vuln) []string {
	compare := component.versionOrder()
	var fixes []string
	for _, version := range finding.FixVersions {
		if version != "" && !component.includes(version, compare) {
			fixes = append(fixes, version)
		}
	}
	slices.SortFunc(fixes, compare)
	return slices.Compact(fixes)
}

func (component Component) includes(fix string, compare func(a, b string) int) bool {
	if component.InstalledVersion != nil {
		installed := component.ConfirmedInstalledVersion()
		return installed != "" && compare(installed, fix) >= 0
	}
	// Older records lack the ecosystem, so only a difference in the numeric parts is certain.
	recorded := usableVersion(component.Version)
	return recorded != "" && (recorded == fix || compareVersions(parseVersion(recorded), parseVersion(fix)) > 0)
}

func (component Component) versionOrder() func(a, b string) int {
	ecosystem := ""
	if component.InstalledVersion != nil {
		ecosystem = component.InstalledVersion.Ecosystem
	}
	return func(a, b string) int {
		if parsed, err := semantic.Parse(a, ecosystem); err == nil {
			if order, err := parsed.CompareStr(b); err == nil {
				return cmp.Or(order, cmp.Compare(a, b))
			}
		}
		return cmp.Or(compareVersions(parseVersion(a), parseVersion(b)), cmp.Compare(a, b))
	}
}

func fixedBy(finding Vuln, listed []string, candidate string, compare func(a, b string) int) bool {
	if finding.RepairEvidence != nil {
		return !finding.RepairEvidence.affects(candidate)
	}
	if len(listed) == 0 {
		return false
	}
	// Without affected ranges, a fix covers its own release branch and anything past the last fix of its major version.
	sameMajor := slices.DeleteFunc(slices.Clone(listed), func(fix string) bool { return IsBreakingChange(fix, candidate) })
	if len(sameMajor) == 0 {
		return compare(candidate, listed[len(listed)-1]) >= 0
	}
	return compare(candidate, sameMajor[len(sameMajor)-1]) >= 0 || slices.ContainsFunc(sameMajor, func(fix string) bool {
		return sameBranch(fix, candidate) && compare(candidate, fix) >= 0
	})
}

func sameBranch(a, b string) bool {
	first, second := parseVersion(a).Parts, parseVersion(b).Parts
	return len(first) > 1 && len(second) > 1 && first[0] == second[0] && first[1] == second[1]
}
