// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package ssbom

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"ex-sbom/util"
	"ex-sbom/util/file"

	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
)

type (
	// FormattedSBOM is a struct that contains the formatted SBOM data, which is originally in SPDX or CycloneDX defined format.
	FormattedSBOM struct {
		Components      []string
		DependencyLevel map[int][]string
		Dependency      map[string][]string
		// Reverse dependency is designed for finding out the components that depend on a specific component
		// in this case the specific one with vuln that the CVSS score is higher than 7(or user defined)
		ReverseDependency map[string][]string
		// ComponentToLevel is an map with util designed for finding out the level of a specific component
		// in this case it is used for topology drawing
		ComponentToLevel map[string]int
		ComponentInfo    map[string]Component
		ReportSource     *ReportSource `json:"report_source,omitempty"`
	}

	// Component is a struct that contains the information from both the original SBOM file and scanned info from the osv-scanner util
	Component struct {
		Name             string                    `json:"name"`
		Version          string                    `json:"version"`
		EffectiveVersion string                    `json:"effective_version,omitempty"`
		InstalledVersion *InstalledVersionEvidence `json:"installed_version,omitempty"`
		// VulnNumber is the number of total vulnerabilities that the component has
		VulnNumber      int         `json:"vuln_number"`
		Vulns           []Vuln      `json:"vulns"`
		ContainsVulnDep bool        `json:"contains_vuln_dep"`
		Licences        string      `json:"licences"`
		QueryStatus     QueryStatus `json:"query_status,omitempty"`
		QueryReason     string      `json:"query_reason,omitempty"`
	}

	VlunDepPath struct {
		Start string   `json:"start"`
		End   string   `json:"end"`
		Path  []string `json:"path"`
	}

	// Vuln is a struct that contains the information of the vulnerability within the component(if existing)
	Vuln struct {
		ID          string   `json:"id"`
		Summary     string   `json:"summary"`
		Aliases     []string `json:"aliases,omitempty"`
		Published   string   `json:"published,omitempty"`
		AdvisoryURL string   `json:"advisory_url,omitempty"`
		// Details is the description of the vulnerability, which is in markdown format, including root cause and patch information
		Details     string `json:"details"`
		CVSSScore   string `json:"cvss_score"`
		CVSSVersion string `json:"cvss_version,omitempty"`
		// SuggestFixVersion is a distinct list of versions that the user can upgrade to prevent the vulnerability
		// here concat the versions with ", " as the separator

		SuggestFixVersion string `json:"suggest_fix_version"`
		OtherFixVersions  string `json:"other_fix_versions"`

		EPSS        string    `json:"epss,omitempty"`
		EPSSDate    string    `json:"epss_date,omitempty"`
		EPSSCVE     string    `json:"epss_cve,omitempty"`
		EPSSPartial bool      `json:"epss_partial,omitempty"`
		LEV         string    `json:"lev,omitempty"`
		LEVMethod   string    `json:"lev_method,omitempty"`
		LEVFirst    string    `json:"lev_first,omitempty"`
		LEVAsOf     string    `json:"lev_as_of,omitempty"`
		LEVPartial  bool      `json:"lev_partial,omitempty"`
		LEVCVE      string    `json:"lev_cve,omitempty"`
		CVEIDs      []string  `json:"cve_ids,omitempty"`
		CWEIDs      []string  `json:"cwe_ids,omitempty"`
		KEV         KEVStatus `json:"kev,omitempty"`
		KEVCVE      string    `json:"kev_cve,omitempty"`
		KEVCVEs     []string  `json:"kev_cves,omitempty"`

		RepairEvidence *RepairEvidence `json:"repair_evidence,omitempty"`
		FixVersions    []string        `json:"fix_versions,omitempty"`
	}

	version struct {
		Original string `json:"original"`
		Parts    []int  `json:"parts"`
	}
)

var (
	CVSSThreshold = float64(7)
)

func (bom FormattedSBOM) GetVulnComponents() []string {
	var vulnComponents []string

	for compName, info := range bom.ComponentInfo {
		if info.VulnNumber > 0 {
			vulnComponents = append(vulnComponents, compName)
		}
	}

	slices.Sort(vulnComponents)
	return vulnComponents
}

// sortFormattedSBOM sorts all slices inside FormattedSBOM so that the result is
// deterministic regardless of map iteration order during construction.
// Must be called before HashSBOM and repo.Save.
func sortFormattedSBOM(sbom *FormattedSBOM) {
	sort.Strings(sbom.Components)

	for level := range sbom.DependencyLevel {
		sort.Strings(sbom.DependencyLevel[level])
	}

	for name := range sbom.Dependency {
		sort.Strings(sbom.Dependency[name])
	}

	for name := range sbom.ReverseDependency {
		sort.Strings(sbom.ReverseDependency[name])
	}

	for _, component := range sbom.ComponentInfo {
		for i := range component.Vulns {
			slices.Sort(component.Vulns[i].FixVersions)
			slices.Sort(component.Vulns[i].CVEIDs)
			slices.Sort(component.Vulns[i].CWEIDs)
			slices.Sort(component.Vulns[i].KEVCVEs)
			if versions := component.Vulns[i].OtherFixVersions; strings.Contains(versions, ", ") {
				other := strings.Split(versions, ", ")
				slices.Sort(other)
				component.Vulns[i].OtherFixVersions = getVersionString(other)
			}
		}
		slices.SortFunc(component.Vulns, compareVulns)
	}
}

// compareVulns orders findings by all persisted fields, with fix candidates last
// so removing that historical field does not change the order of distinct findings.
func compareVulns(a, b Vuln) int {
	return cmp.Or(
		cmp.Compare(a.ID, b.ID),
		cmp.Compare(a.Summary, b.Summary),
		cmp.Compare(a.Details, b.Details),
		cmp.Compare(a.CVSSScore, b.CVSSScore),
		cmp.Compare(a.CVSSVersion, b.CVSSVersion),
		cmp.Compare(a.SuggestFixVersion, b.SuggestFixVersion),
		cmp.Compare(a.OtherFixVersions, b.OtherFixVersions),
		cmp.Compare(a.EPSS, b.EPSS),
		cmp.Compare(a.EPSSDate, b.EPSSDate),
		cmp.Compare(a.EPSSCVE, b.EPSSCVE),
		cmp.Compare(strconv.FormatBool(a.EPSSPartial), strconv.FormatBool(b.EPSSPartial)),
		cmp.Compare(a.LEV, b.LEV),
		cmp.Compare(a.LEVMethod, b.LEVMethod),
		cmp.Compare(a.LEVFirst, b.LEVFirst),
		cmp.Compare(a.LEVAsOf, b.LEVAsOf),
		cmp.Compare(strconv.FormatBool(a.LEVPartial), strconv.FormatBool(b.LEVPartial)),
		cmp.Compare(a.LEVCVE, b.LEVCVE),
		slices.Compare(a.CVEIDs, b.CVEIDs),
		slices.Compare(a.CWEIDs, b.CWEIDs),
		cmp.Compare(a.KEV, b.KEV),
		cmp.Compare(a.KEVCVE, b.KEVCVE),
		slices.Compare(a.KEVCVEs, b.KEVCVEs),
		slices.Compare(a.FixVersions, b.FixVersions),
		compareRepairEvidence(a.RepairEvidence, b.RepairEvidence),
		slices.Compare(a.Aliases, b.Aliases), cmp.Compare(a.Published, b.Published), cmp.Compare(a.AdvisoryURL, b.AdvisoryURL),
	)
}

func componentNames(names []string) map[string]int {
	reserved := make(map[string]int, len(names))
	for _, name := range names {
		reserved[name]++
	}
	return reserved
}

// Keep name keys for unique names. For shared names, use source references so
// the graph and component records agree even when the input order changes.
func componentKey(name, ref, fallback string, reserved map[string]int, components map[string]Component) string {
	if reserved[name] == 1 {
		return name
	}
	if ref == "" {
		ref = fallback
	}
	key := name + " (" + ref + ")"
	if ref == "" {
		key = name + " (component)"
	}
	candidate := key
	for suffix := 2; ; suffix++ {
		_, reservedName := reserved[candidate]
		_, used := components[candidate]
		if !reservedName && !used {
			return candidate
		}
		candidate = key + " #" + strconv.Itoa(suffix)
	}
}

// HashSBOM returns the SHA-256 hex string of the JSON-serialized FormattedSBOM.
// Report provenance can change on a repeated scan without changing its identity.
// Call sortFormattedSBOM first to normalize slice order.
func HashSBOM(sbom FormattedSBOM) string {
	sbom.ReportSource = nil
	b, err := json.Marshal(sbom)
	if err != nil {
		slog.Error("HashSBOM: unreachable marshal failure", "error", err)
		return ""
	}

	return fmt.Sprintf("%x", sha256.Sum256(b))
}

// legacyHashSBOM matches checksums saved before fix candidates and query metadata
// were included in the JSON result. It is used only for duplicate lookup; new
// preview tokens and saves always bind the complete result through HashSBOM.
func legacyHashSBOM(sbom FormattedSBOM) string {
	return HashSBOM(stripHistoricalFields(sbom, true))
}

func stripHistoricalFields(sbom FormattedSBOM, stripFixVersions bool) FormattedSBOM {
	if sbom.ComponentInfo == nil {
		return sbom
	}
	components := make(map[string]Component, len(sbom.ComponentInfo))
	for name, component := range sbom.ComponentInfo {
		component.EffectiveVersion = ""
		component.QueryStatus = ""
		component.QueryReason = ""
		if len(component.Vulns) != 0 {
			component.Vulns = slices.Clone(component.Vulns)
			for i := range component.Vulns {
				component.Vulns[i].CWEIDs = nil
				if stripFixVersions {
					component.Vulns[i].FixVersions = nil
				}
			}
			if len(component.Vulns) > 1 {
				slices.SortFunc(component.Vulns, compareVulns)
			}
		}
		components[name] = component
	}
	sbom.ComponentInfo = components
	return sbom
}

func historicalChecksums(checksum string, sbom FormattedSBOM) []string {
	candidates := make([]string, 0, 3)
	add := func(sum string) {
		if sum != "" && !slices.Contains(candidates, sum) {
			candidates = append(candidates, sum)
		}
	}
	add(checksum)
	add(HashSBOM(stripHistoricalFields(sbom, false)))
	add(legacyHashSBOM(sbom))
	return candidates
}

// normalizeOldFixVersionDisplay collapses the two display lists for old-checksum
// lookup. Scanner order used to decide which numerically tied version was suggested.
func normalizeOldFixVersionDisplay(sbom FormattedSBOM) FormattedSBOM {
	sbom.ComponentInfo = maps.Clone(sbom.ComponentInfo)
	for name, component := range sbom.ComponentInfo {
		component.Vulns = slices.Clone(component.Vulns)
		for i := range component.Vulns {
			vuln := &component.Vulns[i]
			versions := strings.Split(vuln.OtherFixVersions, ", ")
			for _, suggestion := range strings.Split(vuln.SuggestFixVersion, ", ") {
				// Older suggestions dropped a leading v while Other retained the raw candidate.
				if !slices.Contains(versions, "v"+suggestion) {
					versions = append(versions, suggestion)
				}
			}
			versions = slices.DeleteFunc(versions, func(v string) bool { return v == "" })
			slices.Sort(versions)
			vuln.SuggestFixVersion = ""
			vuln.OtherFixVersions = getVersionString(slices.Compact(versions))
		}
		slices.SortFunc(component.Vulns, compareVulns)
		sbom.ComponentInfo[name] = component
	}
	return sbom
}

func GetVulnDepPaths(startComp string, endComps []string, depMap map[string][]string) []VlunDepPath {
	var paths []VlunDepPath

	// If startComp is not in depMap, return empty slice
	if _, ok := depMap[startComp]; !ok {
		return paths
	}

	sortedEnds := slices.Clone(endComps)
	slices.Sort(sortedEnds)
	sortedEnds = slices.Compact(sortedEnds)

	// Precompute sorted neighbor lists once so equal-length ties are
	// deterministic without sorting on every BFS query.
	sortedNeighbors := make(map[string][]string, len(depMap))
	for node, deps := range depMap {
		cloned := slices.Clone(deps)
		slices.Sort(cloned)
		sortedNeighbors[node] = cloned
	}

	for _, endComp := range sortedEnds {
		// Skip if start and end are the same
		if startComp == endComp {
			continue
		}

		visited := map[string]bool{startComp: true}
		parent := make(map[string]string)
		queue := []string{startComp}
		found := false

		for head := 0; head < len(queue) && !found; head++ {
			current := queue[head]
			for _, next := range sortedNeighbors[current] {
				if visited[next] {
					continue
				}
				visited[next] = true
				parent[next] = current
				if next == endComp {
					found = true
					break
				}
				queue = append(queue, next)
			}
		}

		if found {
			var path []string
			for cur := endComp; cur != startComp; cur = parent[cur] {
				path = append(path, cur)
			}
			path = append(path, startComp)
			slices.Reverse(path)
			paths = append(paths, VlunDepPath{
				Start: startComp,
				End:   endComp,
				Path:  path,
			})
		}
	}

	return paths
}

// 1. purge the versions that are lower than the current version
// 2. find the smallest version of each array
// 3. return the biggest version from the result of step 2
// If there are no versions higher than the current version, return an empty string
func GetSuggestFixVersions(current string, versions ...[]string) string {
	currentVer := parseVersion(current)
	var candidates []version

	// Process each version array
	for _, verList := range versions {
		var higherVersions []version

		// Filter to only keep versions higher than current
		for _, ver := range verList {
			parsedVer := parseVersion(ver)
			if compareVersions(parsedVer, currentVer) > 0 {
				higherVersions = append(higherVersions, parsedVer)
			}
		}

		// If we have higher versions, find the smallest
		if len(higherVersions) > 0 {
			// Sort in ascending order
			sort.Slice(higherVersions, func(i, j int) bool {
				return compareVersions(higherVersions[i], higherVersions[j]) < 0
			})

			// Add the smallest to candidates
			candidates = append(candidates, higherVersions[0])
		}
	}

	// If no candidates, return empty string
	if len(candidates) == 0 {
		return ""
	}

	// Find the biggest among the candidates
	sort.Slice(candidates, func(i, j int) bool {
		return compareVersions(candidates[i], candidates[j]) > 0 // Sort in descending order
	})

	// Return the original string of the highest version
	return candidates[0].Original
}

func IsBreakingChange(current, suggest string) bool {
	currentVer := parseVersion(current)
	suggestVer := parseVersion(suggest)

	// Compare major versions
	if len(currentVer.Parts) > 0 && len(suggestVer.Parts) > 0 &&
		currentVer.Parts[0] != suggestVer.Parts[0] {
		return true
	}

	return false
}

func HasSevereVuln(vulns []Vuln) bool {
	var hasSevere bool

	for _, v := range vulns {
		if v.CVSSScore != "" {
			score, err := strconv.ParseFloat(v.CVSSScore, 64)
			if err == nil && score >= CVSSThreshold {
				hasSevere = true
				break
			}
		}
	}

	return hasSevere
}

func IsSevereVuln(v Vuln) bool {
	if v.CVSSScore == "" {
		return false
	}

	score, err := strconv.ParseFloat(v.CVSSScore, 64)
	if err != nil {
		return false
	}

	return score >= CVSSThreshold
}

func getComponentToLevel(DependencyLevel map[int][]string) map[string]int {
	componentToLevel := make(map[string]int)

	for level, components := range DependencyLevel {
		for _, component := range components {
			componentToLevel[component] = level
		}
	}

	return componentToLevel
}

func buildVulns(pkg models.PackageVulns, version string, identity *file.PackageVersion) []Vuln {
	var vulns []Vuln
	var groupFallbacks map[string]cvssRating
	byID := make(map[string]int)
	for _, v := range pkg.Vulnerabilities {
		if v == nil {
			continue
		}
		allFixVers := getAllFixVersions(v, identity)
		var evidence *RepairEvidence
		if identity != nil {
			evidence = matchedRepairEvidence(v, *identity)
		}
		slices.Sort(allFixVers)
		suggestFix := findNearestVersions(version, allFixVers)
		otherFixVer := getDiff(allFixVers, suggestFix)

		identifier := getCVEFromAliases(v.Aliases)
		if strings.HasPrefix(v.Id, "CVE-") && !strings.HasPrefix(identifier, "CVE-") {
			identifier = v.Id
		}
		if identifier == "" {
			identifier = v.Id
		}
		cvss, standard := advisoryCVSS(v, identity)
		if cvss == "" {
			if groupFallbacks == nil {
				groupFallbacks = groupCVSSByID(pkg)
			}
			fallback := groupFallbacks[v.Id]
			cvss, standard = fallback.score, fallback.version
		}
		aliases, published, link := advisoryReference(v, identifier)
		candidate := Vuln{
			Aliases: aliases, Published: published, AdvisoryURL: link,
			ID:                identifier,
			CVEIDs:            findingCVEs(v.Id, v.Aliases),
			CWEIDs:            advisoryCWEIDs(v),
			Summary:           v.Summary,
			Details:           v.Details,
			CVSSScore:         cvss,
			CVSSVersion:       standard,
			SuggestFixVersion: getVersionString(suggestFix),
			OtherFixVersions:  getVersionString(otherFixVer),

			FixVersions:    allFixVers,
			RepairEvidence: evidence,
		}
		if candidate.ID != "" {
			if idx, exists := byID[candidate.ID]; exists {
				vulns[idx] = mergeVulns(vulns[idx], candidate, version)
				continue
			}
			byID[candidate.ID] = len(vulns)
		}
		vulns = append(vulns, candidate)
	}
	return vulns
}

func mergeVulns(a, b Vuln, installedVersion string) Vuln {
	merged := a
	merged.Summary = preferLongerText(a.Summary, b.Summary)
	merged.Details = preferLongerText(a.Details, b.Details)
	merged.AdvisoryURL = preferAdvisoryURL(a.AdvisoryURL, b.AdvisoryURL)
	merged.Published = earlierTimestamp(a.Published, b.Published)
	merged.CVSSScore, merged.CVSSVersion = higherCVSS(a.CVSSScore, a.CVSSVersion, b.CVSSScore, b.CVSSVersion)

	aliases := mergeUniqueStrings(a.Aliases, b.Aliases, func(id string) bool {
		return id == "" || id == merged.ID
	})
	merged.Aliases = aliases
	merged.CVEIDs = mergeUniqueStrings(a.CVEIDs, b.CVEIDs, func(id string) bool { return id == "" })
	merged.CWEIDs = mergeUniqueStrings(a.CWEIDs, b.CWEIDs, func(id string) bool { return id == "" })

	fixVersions := mergeUniqueStrings(a.FixVersions, b.FixVersions, func(v string) bool { return v == "" })
	merged.FixVersions = fixVersions
	suggestFix := findNearestVersions(installedVersion, fixVersions)
	otherFixVer := getDiff(fixVersions, suggestFix)
	merged.SuggestFixVersion = getVersionString(suggestFix)
	merged.OtherFixVersions = getVersionString(otherFixVer)
	merged.RepairEvidence = mergeRepairEvidence(a.RepairEvidence, b.RepairEvidence)
	return merged
}

func mergeUniqueStrings(a, b []string, drop func(string) bool) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	combined := make([]string, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	slices.Sort(combined)
	combined = slices.Compact(combined)
	if drop != nil {
		combined = slices.DeleteFunc(combined, drop)
	}
	if len(combined) == 0 {
		return nil
	}
	return combined
}

func preferLongerText(a, b string) string {
	ta, tb := strings.TrimSpace(a), strings.TrimSpace(b)
	switch {
	case ta == "":
		return b
	case tb == "":
		return a
	case len(tb) > len(ta):
		return b
	case len(ta) > len(tb):
		return a
	case b < a:
		return b
	default:
		return a
	}
}

func advisoryURLRank(raw string) int {
	switch {
	case strings.Contains(raw, "nvd.nist.gov"):
		return 3
	case strings.Contains(raw, "github.com/advisories"):
		return 2
	case strings.Contains(raw, "pkg.go.dev/vuln"):
		return 1
	default:
		return 0
	}
}

func preferAdvisoryURL(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	ra, rb := advisoryURLRank(a), advisoryURLRank(b)
	switch {
	case rb > ra:
		return b
	case ra > rb:
		return a
	case b < a:
		return b
	default:
		return a
	}
}

func earlierTimestamp(a, b string) string {
	switch {
	case a == "":
		return b
	case b == "":
		return a
	}
	ta, errA := time.Parse(time.RFC3339Nano, a)
	tb, errB := time.Parse(time.RFC3339Nano, b)
	switch {
	case errA == nil && errB == nil:
		if tb.Before(ta) {
			return b
		}
		if ta.Before(tb) {
			return a
		}
		return min(a, b)
	case errA == nil:
		return a
	case errB == nil:
		return b
	default:
		return min(a, b)
	}
}

func higherCVSS(scoreA, verA, scoreB, verB string) (string, string) {
	fa, errA := strconv.ParseFloat(scoreA, 64)
	fb, errB := strconv.ParseFloat(scoreB, 64)
	validA := scoreA != "" && errA == nil
	validB := scoreB != "" && errB == nil
	switch {
	case validA && validB:
		if fb > fa || (fb == fa && verB > verA) {
			return scoreB, verB
		}
		return scoreA, verA
	case validA:
		return scoreA, verA
	case validB:
		return scoreB, verB
	default:
		return cmp.Or(scoreA, scoreB), cmp.Or(verA, verB)
	}
}

func mergeRepairEvidence(a, b *RepairEvidence) *RepairEvidence {
	if a == nil || b == nil || !a.matches(b) {
		return nil
	}
	ranges := make([]RepairInterval, 0, len(a.Ranges)+len(b.Ranges))
	ranges = append(ranges, a.Ranges...)
	ranges = append(ranges, b.Ranges...)
	slices.SortFunc(ranges, compareRepairIntervals)
	ranges = slices.Compact(ranges)
	return &RepairEvidence{
		AdvisoryID: min(a.AdvisoryID, b.AdvisoryID),
		Ecosystem:  a.Ecosystem,
		Package:    a.Package,
		Installed:  a.Installed,
		Ranges:     ranges,
		Versions:   mergeUniqueStrings(a.Versions, b.Versions, nil),
	}
}

func packageFindings(pkgs map[file.PackageVersion]models.PackageVulns, key file.PackageVersion) []Vuln {
	if key.Name == "" {
		return nil
	}
	return buildVulns(pkgs[key], key.Version, &key)
}

func getCVEFromAliases(aliases []string) string {
	for _, alias := range aliases {
		if strings.HasPrefix(alias, "CVE-") {
			return alias
		}
	}

	var nonCVEAliases strings.Builder

	for i, alias := range aliases {
		nonCVEAliases.WriteString(alias)
		if i != len(aliases)-1 {
			nonCVEAliases.WriteString(", ")
		}
	}

	return nonCVEAliases.String()
}

func getVersionString(strs []string) string {
	if len(strs) == 0 {
		return ""
	}

	var version strings.Builder
	for i, s := range strs {
		if i > 0 {
			version.WriteString(", ")
		}
		version.WriteString(s)
	}

	return version.String()
}

func affectedMatchesIdentity(pkg *osvschema.Package, identity *file.PackageVersion) bool {
	if identity == nil || identity.Name == "" {
		return true
	}
	if pkg == nil || pkg.GetName() == "" {
		return false
	}
	ecoA, errA := osvecosystem.Parse(identity.Ecosystem)
	ecoB, errB := osvecosystem.Parse(pkg.GetEcosystem())
	if errA == nil && errB == nil && !ecoA.IsEmpty() && !ecoB.IsEmpty() {
		if !ecoA.Equal(ecoB) {
			return false
		}
	} else if !strings.EqualFold(identity.Ecosystem, pkg.GetEcosystem()) {
		return false
	}
	if strings.EqualFold(identity.Ecosystem, "PyPI") {
		return file.NormalizePythonName(pkg.GetName()) == file.NormalizePythonName(identity.Name)
	}
	if strings.EqualFold(identity.Ecosystem, "NuGet") {
		return strings.EqualFold(pkg.GetName(), identity.Name)
	}
	return pkg.GetName() == identity.Name
}

func getAllFixVersions(v *osvschema.Vulnerability, identity *file.PackageVersion) []string {
	var fixVersions []string

	for _, affected := range v.GetAffected() {
		if !affectedMatchesIdentity(affected.GetPackage(), identity) {
			continue
		}
		for _, r := range affected.GetRanges() {
			for _, e := range r.GetEvents() {
				if e.GetFixed() != "" && !slices.Contains(fixVersions, e.GetFixed()) {
					fixVersions = append(fixVersions, e.GetFixed())
				}
			}
		}
	}

	return fixVersions
}

func getReverseDep(Dependency map[string][]string) map[string][]string {
	// TODO: calculate non-root package number for pre-allocate the slice
	reverseDependency := make(map[string][]string)

	for k, v := range Dependency {
		for _, dep := range v {
			if _, ok := reverseDependency[dep]; !ok {
				reverseDependency[dep] = []string{}
			}
			reverseDependency[dep] = append(reverseDependency[dep], k)
		}
	}

	return reverseDependency
}

func getRootComponents(allComponents []string, depthMap map[int][]string) []string {
	var nonRoots []string

	for _, components := range depthMap {
		nonRoots = append(nonRoots, components...)
	}

	return getDiff(allComponents, nonRoots)
}

func getDiff(a, b []string) []string {
	bMap := make(map[string]struct{}, len(b))
	for _, itemB := range b {
		bMap[itemB] = struct{}{}
	}

	result := make([]string, 0, len(a))
	for _, itemA := range a {
		if _, exists := bMap[itemA]; !exists {
			result = append(result, itemA)
		}
	}

	return result
}

// getAffecteds is a util function that returns the components that have direct or indirect relationship with the given component
func getAffecteds(name string, ReverseDependency map[string][]string) []string {
	seen := make(map[string]bool)
	var affected []string

	var traverse func(component string)
	traverse = func(component string) {
		if seen[component] {
			return
		}
		seen[component] = true

		deps, ok := ReverseDependency[component]
		if !ok || len(deps) == 0 {
			return
		}

		for _, dep := range deps {
			affected = append(affected, dep)
			traverse(dep)
		}
	}

	traverse(name)
	return util.StringSlice(affected)
}

func parseVersion(v string) version {
	if len(v) > 0 && rune(v[0]) == 'v' {
		v = v[1:]
	}

	// Split by periods to get version segments
	parts := strings.Split(v, ".")
	intParts := make([]int, len(parts))

	for i, p := range parts {
		// Extract only the numeric prefix from each part
		numericPrefix := ""
		for _, char := range p {
			if char >= '0' && char <= '9' {
				numericPrefix += string(char)
			} else {
				// Stop at first non-numeric character
				break
			}
		}

		// Convert the numeric prefix to integer
		if numericPrefix != "" {
			intParts[i], _ = strconv.Atoi(numericPrefix)
		}
	}

	return version{Original: v, Parts: intParts}
}

// Compare a < b: -1, a == b: 0, a > b: 1
func compareVersions(a, b version) int {
	for i := 0; i < len(a.Parts) && i < len(b.Parts); i++ {
		if a.Parts[i] < b.Parts[i] {
			return -1
		} else if a.Parts[i] > b.Parts[i] {
			return 1
		}
	}

	if len(a.Parts) < len(b.Parts) {
		return -1
	} else if len(a.Parts) > len(b.Parts) {
		return 1
	}

	return 0
}

func findNearestVersions(target string, versions []string) []string {
	targetVersion := parseVersion(target)
	var sameMajorHigher []version      // Same major version and higher than target
	var differentMajorHigher []version // Different major version and higher than target
	allOlder := true

	for _, v := range versions {
		ver := parseVersion(v)
		cmp := compareVersions(ver, targetVersion)

		if cmp > 0 { // Higher version
			allOlder = false

			// Check if same major
			if len(ver.Parts) > 0 && len(targetVersion.Parts) > 0 &&
				ver.Parts[0] == targetVersion.Parts[0] {
				sameMajorHigher = append(sameMajorHigher, ver)
			} else {
				differentMajorHigher = append(differentMajorHigher, ver)
			}
		} else if cmp == 0 { // Equal version
			allOlder = false
		}
	}

	// If all versions are older, return empty slice
	if allOlder {
		return nil
	}

	// Break numeric ties by the original spelling so scanner order cannot pick a different fix.
	compareCandidates := func(a, b version) int {
		return cmp.Or(compareVersions(a, b), strings.Compare(a.Original, b.Original))
	}
	slices.SortFunc(sameMajorHigher, compareCandidates)
	slices.SortFunc(differentMajorHigher, compareCandidates)

	var result []string

	// Add lowest same major version (if any)
	if len(sameMajorHigher) > 0 {
		result = append(result, sameMajorHigher[0].Original)
	}

	// Add lowest different major version (if any)
	if len(differentMajorHigher) > 0 {
		result = append(result, differentMajorHigher[0].Original)
	}

	return result
}
