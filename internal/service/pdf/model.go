// SPDX-License-Identifier: MIT

package pdf

import (
	"cmp"
	"maps"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"ex-sbom/client/cisa"
	ssbom "ex-sbom/internal/service/sbom"
)

type fixKind int

const (
	fixUnlisted fixKind = iota
	fixListed
	fixRecommended
)

type finding struct {
	ssbom.Vuln
	level     int
	malicious bool
	hasCVE    bool
	kev       ssbom.KEVStatus
	fixed     bool
	unfixed   bool
	listed    []string
	anchor    string
}

type repair struct {
	key, name, version, ecosystem string
	instances, identical          int
	priority                      ssbom.RemediationPriority
	malicious, kev                bool
	unknownVersion                versionGap
	level                         int
	maybeHigher                   bool
	fix                           fixKind
	fixVersion                    string
	newMajor, newMinor            bool
	fixes, left                   []finding
	parents                       []string
	findings                      []finding
}

type versionGap int

const (
	versionKnown versionGap = iota
	versionConflict
	versionIncomplete
	versionUnchecked
)

type queryState int

const (
	queried queryState = iota
	unqueried
	queryFailed
	queryUnrecorded
)

type listing struct {
	key       string
	component ssbom.Component
	state     queryState
	scope     string
}

type model struct {
	source         ssbom.ReportSource
	listings       []listing
	repairs        []repair
	ranks          map[string]int
	names          map[string]string
	hasEdges       bool
	states         map[queryState]int
	affected       int
	malicious      int
	exploited      int
	levels         [severityCritical + 1]int
	fixes          [fixRecommended + 1]int
	findings       int
	checkedKEV     int
	uncheckedKEV   int
	withoutCVE     int
	unknownExploit []string
	incomplete     bool
	maliciousKEV   bool
}

func newModel(bom ssbom.FormattedSBOM) *model {
	m := &model{ranks: map[string]int{}, names: map[string]string{}, states: map[queryState]int{}, hasEdges: hasComponentEdge(bom)}
	if bom.ReportSource != nil {
		m.source = *bom.ReportSource
	}
	levels := pdfLevels(bom)
	m.listComponents(bom, levels)
	threshold := ssbom.RemediationThreshold
	var previous ssbom.ComponentAssessment
	for _, assessment := range bom.RemediationAssessments(&threshold) {
		component := bom.ComponentInfo[assessment.Key]
		row := m.newRepair(assessment, component)
		if levels[assessment.Key] > 0 {
			row.parents = m.parents(bom, assessment.Key)
		}
		m.count(row)
		if last := len(m.repairs) - 1; last >= 0 && sameRepair(m.repairs[last], row) && sameEvidence(bom, previous, assessment, levels) {
			m.repairs[last].instances++
			m.repairs[last].parents = slices.Compact(slices.Sorted(slices.Values(append(m.repairs[last].parents, row.parents...))))
		} else {
			m.repairs = append(m.repairs, row)
		}
		m.ranks[assessment.Key] = len(m.repairs)
		previous = assessment
	}
	identical := map[[2]string]int{}
	for _, row := range m.repairs {
		identical[[2]string{row.name, row.version}] += row.instances
	}
	for i := range m.repairs {
		row := &m.repairs[i]
		row.identical = identical[[2]string{row.name, row.version}]
		slices.SortStableFunc(row.parents, func(a, b string) int {
			rank := func(key string) int { return cmp.Or(m.ranks[key], len(m.repairs)+1) }
			return cmp.Compare(rank(a), rank(b))
		})
		for n := range row.findings {
			row.findings[n].anchor = strconv.Itoa(i) + "/" + strconv.Itoa(n)
			m.findings += row.instances
		}
	}
	return m
}

func (m *model) listComponents(bom ssbom.FormattedSBOM, levels map[string]int) {
	components := make(map[string]ssbom.Component, len(bom.ComponentInfo))
	for _, key := range bom.Components {
		components[key] = ssbom.Component{Name: key, QueryStatus: ssbom.QueryStatus("")}
	}
	maps.Copy(components, bom.ComponentInfo)
	queriedAll := true
	for _, key := range slices.Sorted(maps.Keys(components)) {
		component := components[key]
		component.Name = cmp.Or(component.Name, key)
		m.names[key] = component.Name
		scope := ""
		if level, ok := levels[key]; ok && level == 0 {
			scope = "direct"
		} else if level > 0 {
			scope = "transitive"
		}
		state := componentState(component, m.source.Status)
		m.listings = append(m.listings, listing{key: key, component: component, state: state, scope: scope})
		if len(component.Vulns) == 0 {
			m.states[state]++
		}
		queriedAll = queriedAll && state == queried
	}
	m.incomplete = m.source.Status == ssbom.QueryPartial && queriedAll
	slices.SortStableFunc(m.listings, func(a, b listing) int {
		return cmp.Or(
			cmp.Compare(strings.ToLower(a.component.Name), strings.ToLower(b.component.Name)),
			cmp.Compare(a.component.Name, b.component.Name),
			cmp.Compare(a.component.Version, b.component.Version))
	})
}

func componentState(component ssbom.Component, source ssbom.QueryStatus) queryState {
	switch {
	case len(component.Vulns) > 0 || component.QueryStatus == ssbom.QueryCompleted:
		return queried
	case source == ssbom.QueryFailed:
		return queryFailed
	case component.QueryStatus == ssbom.QueryNotRun:
		return unqueried
	case source == ssbom.QueryCompleted:
		return queried
	case source == ssbom.QueryNotRun:
		return unqueried
	default:
		return queryUnrecorded
	}
}

func (m *model) newRepair(a ssbom.ComponentAssessment, component ssbom.Component) repair {
	row := repair{
		key: a.Key, name: component.Name, version: a.Version, ecosystem: a.Ecosystem, instances: 1,
		priority: a.Driver.Priority, unknownVersion: missingVersion(a, component),
	}
	row.name = cmp.Or(row.name, a.Key)
	if component.InstalledVersion != nil {
		row.ecosystem = cmp.Or(row.ecosystem, component.InstalledVersion.Ecosystem)
	}
	isGo := ssbom.IsGoComponent(&m.source, a.Key, component)
	if isGo {
		row.ecosystem = "Go"
	}
	advisory := component.AdvisoryRepair()
	if a.Upgrade != "" {
		row.fix, row.fixVersion = fixRecommended, a.Upgrade
	} else if advisory.Version != "" {
		row.fix, row.fixVersion = fixListed, advisory.Version
		if isGo {
			row.fixVersion = ssbom.GoCandidateVersions(row.fixVersion)
		}
		row.newMajor = row.version != "" && ssbom.IsBreakingChange(row.version, row.fixVersion)
		row.newMinor = slices.Contains([]string{"npm", "Go", "crates.io"}, row.ecosystem) && !row.newMajor && initialMinor(row.version) != initialMinor(row.fixVersion)
	}
	for _, i := range a.FindingOrder {
		v := component.Vulns[i]
		kev, _ := v.KEVEvidence()
		f := finding{
			Vuln: v, kev: kev, level: ssbom.ClassifyCVSSSeverity(v.CVSSScore), malicious: ssbom.IsMaliciousPackage(v),
			hasCVE: len(v.CVEIDs) > 0 || cisa.IsCVE(v.ID), listed: component.ListedFixes(v),
		}
		if isGo {
			for n := range f.listed {
				f.listed[n] = ssbom.GoCandidateVersions(f.listed[n])
			}
		}
		switch row.fix {
		case fixRecommended:
			f.fixed, f.unfixed = a.CoveredFindings[i], a.StillAffectedFindings[i]
		case fixListed:
			f.fixed = advisory.Fixes[i]
			f.unfixed = !f.fixed
		}
		row.malicious = row.malicious || f.malicious
		row.kev = row.kev || kev == ssbom.KEVListed
		row.findings = append(row.findings, f)
		if f.fixed {
			row.fixes = append(row.fixes, f)
		} else {
			row.left = append(row.left, f)
		}
	}
	unscored := false
	for _, f := range row.findings {
		if !f.malicious {
			row.level = max(row.level, f.level)
			unscored = unscored || f.level == severityUnknown
		}
	}
	row.maybeHigher = unscored && row.level != severityUnknown && row.level != severityCritical
	return row
}

// Any 0.x release may be incompatible: https://semver.org/#spec-item-4
func initialMinor(version string) string {
	parts := strings.SplitN(strings.TrimPrefix(version, "v"), ".", 3)
	if len(parts) < 2 || parts[0] != "0" {
		return ""
	}
	return parts[1]
}

func missingVersion(a ssbom.ComponentAssessment, component ssbom.Component) versionGap {
	evidence := component.InstalledVersion
	switch {
	case component.ConfirmedInstalledVersion() != "":
		return versionKnown
	case evidence != nil && (evidence.Conflicting() || component.Version != "" && component.Version != evidence.Version):
		return versionConflict
	case evidence != nil || a.Version == "":
		return versionIncomplete
	case a.KEVVersionPending || a.Driver.Malicious:
		return versionUnchecked
	default:
		return versionKnown
	}
}

func (m *model) count(row repair) {
	if row.malicious {
		m.malicious++
		m.maliciousKEV = m.maliciousKEV || row.kev
		return
	}
	m.affected++
	m.levels[row.level]++
	m.fixes[row.fix]++
	if row.kev {
		m.exploited++
		if row.unknownVersion != versionKnown {
			m.unknownExploit = append(m.unknownExploit, row.name)
		}
	}
	for _, f := range row.findings {
		switch {
		case !f.hasCVE:
			m.withoutCVE++
		case f.kev == ssbom.KEVUnknown:
			m.uncheckedKEV++
		default:
			m.checkedKEV++
		}
	}
}

func (m *model) parents(bom ssbom.FormattedSBOM, key string) []string {
	var parents []string
	for _, parent := range bom.ReverseDependency[key] {
		if _, listed := bom.ComponentInfo[parent]; listed && parent != key {
			parents = append(parents, parent)
		}
	}
	slices.Sort(parents)
	return slices.Compact(parents)
}

func sameRepair(a, b repair) bool {
	return !a.malicious && a.unknownVersion == versionKnown && b.unknownVersion == versionKnown &&
		a.name == b.name && a.version == b.version && a.ecosystem == b.ecosystem && a.priority == b.priority &&
		a.fix == b.fix && a.fixVersion == b.fixVersion && (len(a.parents) == 0) == (len(b.parents) == 0)
}

func sameEvidence(bom ssbom.FormattedSBOM, a, b ssbom.ComponentAssessment, levels map[string]int) bool {
	first, second := bom.ComponentInfo[a.Key], bom.ComponentInfo[b.Key]
	levelA, knownA := levels[a.Key]
	levelB, knownB := levels[b.Key]
	return knownA == knownB && levelA == levelB &&
		reflect.DeepEqual(first.InstalledVersion, second.InstalledVersion) && reflect.DeepEqual(first.Vulns, second.Vulns)
}
