// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package ssbom

import (
	"cmp"
	"math"
	"slices"
	"strconv"
	"strings"

	"ex-sbom/client/first"
)

const (
	ChangeReasonVersion          = "version"
	ChangeReasonVulnCount        = "vuln_count"
	ChangeReasonLevel            = "level"
	ChangeReasonVulnDep          = "vuln_dep"
	ChangeReasonInstalledVersion = "installed_version"
	ChangeReasonVulnRisk         = "vuln_risk"
)

// ComponentDiff represents a single component difference between two SBOMs.
type ComponentDiff struct {
	KeyB              string `json:"key_b,omitempty"`
	Name              string `json:"name"`
	VersionA          string `json:"version_a,omitempty"`
	VersionB          string `json:"version_b,omitempty"`
	EffectiveVersionA string `json:"effective_version_a,omitempty"`
	EffectiveVersionB string `json:"effective_version_b,omitempty"`
	VulnsA            int    `json:"vulns_a,omitempty"`
	VulnsB            int    `json:"vulns_b,omitempty"`
	// LevelA/LevelB are pointers so level 0 still serializes; both are set on
	// every changed entry so clients can detect topology moves.
	LevelA          *int     `json:"level_a,omitempty"`
	LevelB          *int     `json:"level_b,omitempty"`
	HasVuln         bool     `json:"has_vuln,omitempty"`
	HasVulnA        bool     `json:"has_vuln_a,omitempty"`
	HasVulnB        bool     `json:"has_vuln_b,omitempty"`
	HasVulnDep      bool     `json:"has_vuln_dep,omitempty"`
	HasVulnDepA     bool     `json:"has_vuln_dep_a,omitempty"`
	HasVulnDepB     bool     `json:"has_vuln_dep_b,omitempty"`
	ChangeReasons   []string `json:"change_reasons,omitempty"`
	MaxCvssA        string   `json:"max_cvss_a,omitempty"`
	MaxCvssB        string   `json:"max_cvss_b,omitempty"`
	MaxEpssA        string   `json:"max_epss_a,omitempty"`
	MaxEpssB        string   `json:"max_epss_b,omitempty"`
	MaxEpssPartialA bool     `json:"max_epss_partial_a,omitempty"`
	MaxEpssPartialB bool     `json:"max_epss_partial_b,omitempty"`
	MaxLevA         string   `json:"max_lev_a,omitempty"`
	MaxLevB         string   `json:"max_lev_b,omitempty"`
	MaxLevPartialA  bool     `json:"max_lev_partial_a,omitempty"`
	MaxLevPartialB  bool     `json:"max_lev_partial_b,omitempty"`
	SevereA         bool     `json:"severe_a,omitempty"`
	SevereB         bool     `json:"severe_b,omitempty"`

	InstalledVersionA *InstalledVersionEvidence `json:"installed_version_a,omitempty"`
	InstalledVersionB *InstalledVersionEvidence `json:"installed_version_b,omitempty"`
}

// LevelDiff holds the diff for a single dependency level.
type LevelDiff struct {
	Added       []ComponentDiff `json:"added"`
	Removed     []ComponentDiff `json:"removed"`
	Changed     []ComponentDiff `json:"changed"`
	TotalVulnsA int             `json:"total_vulns_a"`
	TotalVulnsB int             `json:"total_vulns_b"`
}

// DiffResult holds the categorised diff between two SBOMs, grouped by level.
type DiffResult struct {
	ByLevel         map[int]*LevelDiff `json:"by_level"`
	TotalVulnsA     int                `json:"total_vulns_a"`
	TotalVulnsB     int                `json:"total_vulns_b"`
	SeverityCountsA SeverityCounts     `json:"severity_counts_a"`
	SeverityCountsB SeverityCounts     `json:"severity_counts_b"`
	SeverityDelta   SeverityCounts     `json:"severity_delta"`
}

func getOrCreateLevel(result *DiffResult, level int) *LevelDiff {
	if _, ok := result.ByLevel[level]; !ok {
		result.ByLevel[level] = &LevelDiff{
			Added:   []ComponentDiff{},
			Removed: []ComponentDiff{},
			Changed: []ComponentDiff{},
		}
	}

	return result.ByLevel[level]
}

// maxVulnScore returns the highest numeric score from vulns using the given getter.
func maxVulnScore(vulns []Vuln, getter func(Vuln) string) string {
	var maxF float64
	var result string
	for _, v := range vulns {
		val := getter(v)
		if val == "" {
			continue
		}
		f, err := strconv.ParseFloat(val, 64)
		if err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			continue
		}
		if result == "" || f > maxF {
			maxF = f
			result = val
		}
	}
	return result
}

// maxVulnProbabilityStatus omits the aggregate when any finding's evidence is
// partial, and reports whether omission was caused by partial evidence.
func maxVulnProbabilityStatus(vulns []Vuln, evidence func(Vuln) (string, bool)) (string, bool) {
	var maximum string
	var maxProbability float64
	for _, vuln := range vulns {
		raw, lowerBound := evidence(vuln)
		if lowerBound {
			return "", true
		}
		probability, valid := first.ParseProbability(raw)
		if !valid {
			continue
		}
		if maximum == "" || probability > maxProbability {
			maximum = raw
			maxProbability = probability
		}
	}
	return maximum, false
}

type componentRiskSummary struct {
	maxCvss, maxEpss, maxLev string
	epssPartial, levPartial  bool
	severe                   bool
}

func riskSummary(comp Component) componentRiskSummary {
	maxCvss := maxVulnScore(comp.Vulns, func(v Vuln) string { return v.CVSSScore })
	maxEpss, epssPartial := maxVulnProbabilityStatus(comp.Vulns, func(v Vuln) (string, bool) {
		return v.EPSS, v.EPSSPartial
	})
	maxLev, levPartial := maxVulnProbabilityStatus(comp.Vulns, func(v Vuln) (string, bool) {
		value := v.verifiedLEVText()
		return value, value != "" && v.LEVPartial
	})
	return componentRiskSummary{
		maxCvss:     maxCvss,
		maxEpss:     maxEpss,
		maxLev:      maxLev,
		epssPartial: epssPartial,
		levPartial:  levPartial,
		severe:      HasSevereVuln(comp.Vulns),
	}
}

func riskFields(comp Component) (maxCvss, maxEpss, maxLev string, severe bool) {
	summary := riskSummary(comp)
	return summary.maxCvss, summary.maxEpss, summary.maxLev, summary.severe
}

type vulnRiskKey struct {
	id, cvss, epss, lev     string
	kevCVEs                 string
	levPartial, epssPartial bool
	malicious               bool
	kev                     KEVStatus
	signalComplete          bool
}

func diffVulnRisk(v Vuln, source *ReportSource, compareCompleteness bool) vulnRiskKey {
	lev := v.verifiedLEVText()
	kev, kevCVEs := v.KEVEvidence()
	slices.Sort(kevCVEs)
	key := vulnRiskKey{
		id:          v.ID,
		cvss:        v.CVSSScore,
		epss:        v.EPSS,
		lev:         lev,
		levPartial:  lev != "" && v.LEVPartial,
		epssPartial: v.EPSSPartial,
		malicious:   IsMaliciousPackage(v),
		kev:         kev,
		kevCVEs:     strings.Join(slices.Compact(kevCVEs), ","),
	}
	if compareCompleteness {
		key.signalComplete = v.ExploitationSignal(kev, source).Complete
	}
	return key
}

// sameVulnRisks compares findings as a multiset, so source ordering cannot
// produce a false diff and equal counts cannot hide changed findings.
func sameVulnRisks(a, b []Vuln, sourceA, sourceB *ReportSource) bool {
	if len(a) != len(b) {
		return false
	}
	compareCompleteness := sourceA.LEVDisabled() != sourceB.LEVDisabled()
	counts := make(map[vulnRiskKey]int, len(a))
	for _, vuln := range a {
		counts[diffVulnRisk(vuln, sourceA, compareCompleteness)]++
	}
	for _, vuln := range b {
		key := diffVulnRisk(vuln, sourceB, compareCompleteness)
		if counts[key] == 0 {
			return false
		}
		counts[key]--
	}
	return true
}

type diffIdentity struct {
	name    string
	version string
}

type diffCandidates struct {
	key   string
	count int
}

func diffName(key string, component Component) string {
	if component.Name != "" {
		return component.Name
	}
	return key
}

func hasDiffAliases(components map[string]Component) bool {
	for key, component := range components {
		if diffName(key, component) != key {
			return true
		}
	}
	return false
}

func matchDiffComponents(a, b map[string]Component) (map[string]string, map[string]struct{}) {
	matches := make(map[string]string)
	matchedB := make(map[string]struct{})
	// Preserve a matching source alias before looking for survivors by version
	// across different aliases. Two packages can upgrade to versions that were
	// used by a sibling in the previous document.
	for key, compA := range a {
		if compB, ok := b[key]; ok && diffName(key, compA) == diffName(key, compB) {
			matches[key] = key
			matchedB[key] = struct{}{}
		}
	}

	pairUnique := func(includeVersion bool) {
		indexA := unmatchedDiffComponents(a, matches, includeVersion)
		indexB := unmatchedDiffComponents(b, matchedB, includeVersion)
		for identity, keysA := range indexA {
			keysB := indexB[identity]
			if keysA.count == 1 && keysB.count == 1 {
				matches[keysA.key] = keysB.key
				matchedB[keysB.key] = struct{}{}
			}
		}
	}

	pairUnique(true)
	pairUnique(false)
	return matches, matchedB
}

func unmatchedDiffComponents[T any](components map[string]Component, matched map[string]T, includeVersion bool) map[diffIdentity]diffCandidates {
	index := make(map[diffIdentity]diffCandidates)
	for key, component := range components {
		if _, ok := matched[key]; ok {
			continue
		}
		identity := diffIdentity{name: diffName(key, component)}
		if includeVersion {
			identity.version = cmp.Or(component.EffectiveVersion, component.Version)
		}
		entry := index[identity]
		entry.key = key
		entry.count++
		index[identity] = entry
	}
	return index
}

// DiffSBOMs compares two FormattedSBOMs and returns added/removed/changed components grouped by level.
func DiffSBOMs(a, b FormattedSBOM) DiffResult {
	result := DiffResult{
		ByLevel:         make(map[int]*LevelDiff),
		SeverityCountsA: CountBySeverity(a),
		SeverityCountsB: CountBySeverity(b),
	}
	result.SeverityDelta = DiffSeverityCounts(result.SeverityCountsA, result.SeverityCountsB)
	var matches map[string]string
	var matchedB map[string]struct{}
	if hasDiffAliases(a.ComponentInfo) || hasDiffAliases(b.ComponentInfo) {
		matches, matchedB = matchDiffComponents(a.ComponentInfo, b.ComponentInfo)
	}

	for name, compA := range a.ComponentInfo {
		levelA := a.ComponentToLevel[name]
		riskA := riskSummary(compA)

		keyB := name
		compB, exists := b.ComponentInfo[name]
		if matches != nil {
			keyB, exists = matches[name]
			compB = b.ComponentInfo[keyB]
		}
		if !exists {
			getOrCreateLevel(&result, levelA).Removed = append(
				getOrCreateLevel(&result, levelA).Removed,
				ComponentDiff{
					Name:              name,
					VersionA:          compA.Version,
					EffectiveVersionA: compA.EffectiveVersion,
					VulnsA:            compA.VulnNumber,
					HasVuln:           compA.VulnNumber > 0,
					HasVulnA:          compA.VulnNumber > 0,
					HasVulnDep:        compA.ContainsVulnDep,
					HasVulnDepA:       compA.ContainsVulnDep,
					MaxCvssA:          riskA.maxCvss,
					MaxEpssA:          riskA.maxEpss,
					MaxEpssPartialA:   riskA.epssPartial,
					MaxLevA:           riskA.maxLev,
					MaxLevPartialA:    riskA.levPartial,
					SevereA:           riskA.severe,
				},
			)
			continue
		}

		riskB := riskSummary(compB)
		levelB := b.ComponentToLevel[keyB]
		installedA, installedB := compA.InstalledVersion, compB.InstalledVersion
		installedChanged := installedA != installedB &&
			(installedA == nil || installedB == nil || *installedA != *installedB)
		var reasons []string
		if compA.Version != compB.Version || compA.EffectiveVersion != compB.EffectiveVersion {
			reasons = append(reasons, ChangeReasonVersion)
		}
		if compA.VulnNumber != compB.VulnNumber {
			reasons = append(reasons, ChangeReasonVulnCount)
		}
		if levelA != levelB {
			reasons = append(reasons, ChangeReasonLevel)
		}
		if compA.ContainsVulnDep != compB.ContainsVulnDep {
			reasons = append(reasons, ChangeReasonVulnDep)
		}
		if installedChanged {
			reasons = append(reasons, ChangeReasonInstalledVersion)
		}
		if !sameVulnRisks(compA.Vulns, compB.Vulns, a.ReportSource, b.ReportSource) {
			reasons = append(reasons, ChangeReasonVulnRisk)
		}
		if len(reasons) > 0 {
			diff := ComponentDiff{
				Name:              name,
				VersionA:          compA.Version,
				VersionB:          compB.Version,
				EffectiveVersionA: compA.EffectiveVersion,
				EffectiveVersionB: compB.EffectiveVersion,
				VulnsA:            compA.VulnNumber,
				VulnsB:            compB.VulnNumber,
				LevelA:            &levelA,
				LevelB:            &levelB,
				HasVuln:           compA.VulnNumber > 0 || compB.VulnNumber > 0,
				HasVulnA:          compA.VulnNumber > 0,
				HasVulnB:          compB.VulnNumber > 0,
				HasVulnDep:        compA.ContainsVulnDep || compB.ContainsVulnDep,
				HasVulnDepA:       compA.ContainsVulnDep,
				HasVulnDepB:       compB.ContainsVulnDep,
				ChangeReasons:     reasons,
				MaxCvssA:          riskA.maxCvss,
				MaxCvssB:          riskB.maxCvss,
				MaxEpssA:          riskA.maxEpss,
				MaxEpssB:          riskB.maxEpss,
				MaxEpssPartialA:   riskA.epssPartial,
				MaxEpssPartialB:   riskB.epssPartial,
				MaxLevA:           riskA.maxLev,
				MaxLevB:           riskB.maxLev,
				MaxLevPartialA:    riskA.levPartial,
				MaxLevPartialB:    riskB.levPartial,
				SevereA:           riskA.severe,
				SevereB:           riskB.severe,
			}
			if installedChanged {
				diff.InstalledVersionA = installedA
				diff.InstalledVersionB = installedB
			}

			if keyB != name {
				diff.KeyB = keyB
			}
			getOrCreateLevel(&result, levelA).Changed = append(
				getOrCreateLevel(&result, levelA).Changed, diff,
			)
		}
	}

	for name, compB := range b.ComponentInfo {
		_, exists := a.ComponentInfo[name]
		if matchedB != nil {
			_, exists = matchedB[name]
		}
		if !exists {
			levelB := b.ComponentToLevel[name]
			riskB := riskSummary(compB)

			getOrCreateLevel(&result, levelB).Added = append(
				getOrCreateLevel(&result, levelB).Added,
				ComponentDiff{
					Name:              name,
					VersionB:          compB.Version,
					EffectiveVersionB: compB.EffectiveVersion,
					VulnsB:            compB.VulnNumber,
					HasVuln:           compB.VulnNumber > 0,
					HasVulnB:          compB.VulnNumber > 0,
					HasVulnDep:        compB.ContainsVulnDep,
					HasVulnDepB:       compB.ContainsVulnDep,
					MaxCvssB:          riskB.maxCvss,
					MaxEpssB:          riskB.maxEpss,
					MaxEpssPartialB:   riskB.epssPartial,
					MaxLevB:           riskB.maxLev,
					MaxLevPartialB:    riskB.levPartial,
					SevereB:           riskB.severe,
				},
			)
		}
	}

	// Compare each snapshot at its own levels, including components with no diff row.
	totals := make(map[int][2]int)
	for name, component := range a.ComponentInfo {
		result.TotalVulnsA += component.VulnNumber
		level := a.ComponentToLevel[name]
		counts := totals[level]
		counts[0] += component.VulnNumber
		totals[level] = counts
	}
	for name, component := range b.ComponentInfo {
		result.TotalVulnsB += component.VulnNumber
		level := b.ComponentToLevel[name]
		counts := totals[level]
		counts[1] += component.VulnNumber
		totals[level] = counts
	}
	for level, counts := range totals {
		if result.ByLevel[level] != nil || counts[0] != counts[1] {
			ld := getOrCreateLevel(&result, level)
			ld.TotalVulnsA, ld.TotalVulnsB = counts[0], counts[1]
		}
	}

	for _, ld := range result.ByLevel {
		slices.SortFunc(ld.Added, compareComponentDiff)
		slices.SortFunc(ld.Removed, compareComponentDiff)
		slices.SortFunc(ld.Changed, compareComponentDiff)
	}

	return result
}

func compareComponentDiff(a, b ComponentDiff) int {
	return cmp.Or(
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.KeyB, b.KeyB),
		cmp.Compare(a.VersionA, b.VersionA),
		cmp.Compare(a.VersionB, b.VersionB),
		cmp.Compare(a.EffectiveVersionA, b.EffectiveVersionA),
		cmp.Compare(a.EffectiveVersionB, b.EffectiveVersionB),
	)
}
