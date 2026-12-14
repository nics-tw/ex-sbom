// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package ssbom

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"ex-sbom/internal/domain"
	"ex-sbom/util"
	"ex-sbom/util/file"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"
)

func buildCDXResult(bom cdx.BOM, rawData []byte, name string) (FormattedSBOM, string, time.Time, error) {
	components := flattenCdxComponents(nil, bom.Components)
	scanData := rawData
	if scanComponents := cdxScanComponents(bom.Components); scanComponents != bom.Components {
		scanBOM := bom
		scanBOM.Components = scanComponents
		var err error
		scanData, err = json.Marshal(scanBOM)
		if err != nil {
			return FormattedSBOM{}, "", time.Time{}, fmt.Errorf("%w: preparing scan input: %w", ErrScanFailed, err)
		}
	}
	refToName := getCdxBomRefToName(&components)
	keys := getCdxComponents(&components)
	goComponents := make(map[string]bool)
	componentInfo, observation, rawFindings, err := getCdxComponentInfo(&components, scanData, name, keys, refToName, goComponents)
	if err != nil {
		return FormattedSBOM{}, "", time.Time{}, err
	}

	// metadata.component represents the application being described, not a real
	// dependency. Mirror SPDX's treatment of SPDXRef-DOCUMENT: register the ref so
	// it stays resolvable, but filter it from the dependency graph so level 0 is
	// the application's direct dependencies.
	var rootRef string
	if bom.Metadata != nil && bom.Metadata.Component != nil {
		mc := bom.Metadata.Component
		if mc.BOMRef != "" && mc.Name != "" {
			refToName[mc.BOMRef] = mc.Name
			rootRef = mc.BOMRef
		}
	}

	// Resolve any BOMRefs that appear in the dependency graph but are not listed
	// as standalone components (e.g. .NET project references). Names are derived
	// from the BOMRef using nameFromBOMRef.
	resolveMissingRefs(bom.Dependencies, refToName)

	dependency := getCdxDep(bom.Dependencies, refToName, rootRef)
	dependencyLevel := getCdxDependencyDepthMap(bom, getCdxBomRef(&components), refToName, rootRef)

	result := FormattedSBOM{
		Components:        slices.AppendSeq(make([]string, 0, len(componentInfo)), maps.Keys(componentInfo)),
		DependencyLevel:   dependencyLevel,
		Dependency:        dependency,
		ReverseDependency: getReverseDep(dependency),
		ComponentToLevel:  getComponentToLevel(dependencyLevel),
		ComponentInfo:     componentInfo,
		ReportSource:      observedSourceWithRawCount(cdxReportPackages(components), componentInfo, observation, rawFindings),
	}

	result.ReportSource.GoComponents = goComponents
	hasDepInfo := bom.Dependencies != nil && len(*bom.Dependencies) > 0
	result.ReportSource.HasDependencyInfo = &hasDepInfo
	withVuln := []string{}
	for compName, info := range result.ComponentInfo {
		if info.VulnNumber > 0 {
			withVuln = append(withVuln, compName)
		}
	}

	affecteds := []string{}
	for _, compName := range withVuln {
		affected := getAffecteds(compName, result.ReverseDependency)
		if len(affected) > 0 {
			affecteds = append(affecteds, affected...)
		}
	}

	distinct := util.StringSlice(affecteds)
	for _, compName := range distinct {
		componentInfo := result.ComponentInfo[compName]
		componentInfo.ContainsVulnDep = true
		result.ComponentInfo[compName] = componentInfo
	}

	var bomTimestamp time.Time
	if bom.Metadata != nil && bom.Metadata.Timestamp != "" {
		bomTimestamp, _ = time.Parse(time.RFC3339, bom.Metadata.Timestamp)
	}

	sortFormattedSBOM(&result)
	sha256Hash := HashSBOM(result)

	return result, sha256Hash, bomTimestamp, nil
}

func (s *Service) ProcessCDX(projectID domain.ProjectID, name domain.Version, bom cdx.BOM, rawData []byte) error {
	if bom.BOMFormat != cdx.BOMFormat {
		return fmt.Errorf("invalid BOM format: %s", bom.BOMFormat)
	}

	final, sha256Hash, bomTimestamp, err := buildCDXResult(bom, rawData, name)
	if err != nil {
		return err
	}

	unlock := s.cache.LockProject(projectID)
	if err := s.repo.CreateSBOM(projectID, name, final, bomTimestamp, sha256Hash); err != nil {
		slog.Error("Failed to save SBOM to DB", "error", err)
	} else {
		s.cache.setPersisted(projectID, name, final, sha256Hash)
	}
	unlock()

	slog.Info(
		"Process CycloneDX-formatted SBOM successfully",
		"name", util.LogSafe(name),
		"numbers of components", len(final.Components),
		"total levels", fmt.Sprintf("%d", len(final.DependencyLevel)),
	)

	return nil
}

func (s *Service) PreviewCDX(bom cdx.BOM, rawData []byte) (FormattedSBOM, string, time.Time, error) {
	if bom.BOMFormat != cdx.BOMFormat {
		return FormattedSBOM{}, "", time.Time{}, fmt.Errorf("invalid BOM format: %s", bom.BOMFormat)
	}

	return buildCDXResult(bom, rawData, "preview")
}

// nameFromBOMRef extracts a human-readable name from a BOM reference.
// For purl-formatted refs (e.g. pkg:nuget/WebSite@latest), it extracts the package name.
// Falls back to the raw ref string if no pattern matches.
func nameFromBOMRef(ref string) string {
	if !strings.HasPrefix(ref, "pkg:") {
		return ref
	}

	// purl format: pkg:type/[namespace/]name[@version]
	// Strip "pkg:type/" prefix to get "[namespace/]name[@version]"
	parts := strings.SplitN(ref, "/", 2)
	if len(parts) < 2 {
		return ref
	}

	nameWithVersion := parts[1]

	// Remove version suffix (@version)
	if idx := strings.Index(nameWithVersion, "@"); idx != -1 {
		nameWithVersion = nameWithVersion[:idx]
	}

	// Take the last path segment (handles namespace/name)
	segments := strings.Split(nameWithVersion, "/")
	return segments[len(segments)-1]
}

// resolveMissingRefs adds BOMRef→name mappings for any refs that appear in the
// dependency graph but are not already in refToName. This covers project references
// (e.g. .NET projects) that act as dependency intermediaries but are not listed
// as standalone components. Names are derived from the BOMRef via nameFromBOMRef.
func resolveMissingRefs(deps *[]cdx.Dependency, refToName map[string]string) {
	if deps == nil {
		return
	}

	for _, d := range *deps {
		if d.Ref != "" {
			if _, ok := refToName[d.Ref]; !ok {
				refToName[d.Ref] = nameFromBOMRef(d.Ref)
			}
		}

		if d.Dependencies == nil {
			continue
		}

		for _, dep := range *d.Dependencies {
			if _, ok := refToName[dep]; !ok {
				refToName[dep] = nameFromBOMRef(dep)
			}
		}
	}
}

func getCdxComponents(input *[]cdx.Component) []string {
	components := []string{}

	if input != nil {
		for _, c := range *input {
			components = append(components, c.Name)
		}
	}

	return components
}

func getCdxBomRef(input *[]cdx.Component) []string {
	var components []string

	if input != nil {
		for _, c := range *input {
			if c.BOMRef != "" {
				components = append(components, c.BOMRef)
			}
		}
	}

	return util.StringSlice(components)
}

func getCdxBomRefToName(input *[]cdx.Component) map[string]string {
	components := make(map[string]string)

	if input != nil {
		for _, c := range *input {
			if c.BOMRef != "" {
				components[c.BOMRef] = c.Name
			}
		}
	}

	return components
}

func getCdxDependencyDepthMap(sbom cdx.BOM, allComponents []string, refToName map[string]string, rootRef string) map[int][]string {
	graph := make(map[string][]string)
	inDegree := make(map[string]int)
	allNodes := make(map[string]bool)

	for _, ref := range allComponents {
		allNodes[ref] = true
		inDegree[ref] = 0
	}

	if sbom.Dependencies != nil {
		for _, d := range *sbom.Dependencies {
			// Skip the synthetic root app: register its direct deps so they become
			// level-0 nodes, but do not create rootRef→child edges or add rootRef
			// as a node. This aligns CDX behavior with SPDX's isGeneratedRoot.
			if d.Ref == rootRef && rootRef != "" {
				if d.Dependencies != nil {
					for _, dep := range *d.Dependencies {
						allNodes[dep] = true
					}
				}
				continue
			}

			if d.Ref != "" {
				allNodes[d.Ref] = true
			}

			if d.Dependencies == nil {
				continue
			}

			for _, dep := range *d.Dependencies {
				graph[d.Ref] = append(graph[d.Ref], dep)
				inDegree[dep]++
				allNodes[dep] = true
			}
		}
	}

	// BFS from all root nodes (in-degree = 0)
	levelMap := make(map[string]int)
	visited := make(map[string]bool)
	queue := make([]struct {
		node  string
		level int
	}, 0)

	for node := range allNodes {
		if inDegree[node] == 0 {
			queue = append(queue, struct {
				node  string
				level int
			}{node, 0})
			visited[node] = true
		}
	}

	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]

		levelMap[current.node] = current.level

		for _, neighbor := range graph[current.node] {
			if !visited[neighbor] {
				visited[neighbor] = true
				queue = append(queue, struct {
					node  string
					level int
				}{neighbor, current.level + 1})
			}
		}
	}

	// Convert ref-based level map to name-based result.
	// refToName is guaranteed complete after resolveMissingRefs, so missing keys
	// indicate an unexpected ref — log a warning and skip.
	result := make(map[int][]string)

	for node, level := range levelMap {
		name, ok := refToName[node]
		if !ok {
			slog.Warn("unresolved BOMRef in dependency graph", "ref", util.LogSafe(node))
			continue
		}
		result[level] = append(result[level], name)
	}

	for ref := range allNodes {
		if !visited[ref] {
			name, ok := refToName[ref]
			if !ok {
				slog.Warn("unresolved isolated BOMRef", "ref", util.LogSafe(ref))
				continue
			}
			result[0] = append(result[0], name)
		}
	}

	// Re-index levels to remove gaps.
	finalResult := make(map[int][]string)
	nextLevel := 0

	for level := 0; level < len(result)+1; level++ {
		if components, ok := result[level]; ok && len(components) > 0 {
			finalResult[nextLevel] = components
			nextLevel++
		}
	}

	return finalResult
}

func getCdxDep(input *[]cdx.Dependency, refToName map[string]string, rootRef string) map[string][]string {
	dependency := make(map[string][]string)

	if input == nil {
		return dependency
	}

	for _, d := range *input {
		// The metadata.component is a synthetic root describing the application
		// itself; its "depends on" edges are promoted to level-0 by the depth map
		// builder, so exclude them from the Dependency adjacency list.
		if d.Ref == rootRef && rootRef != "" {
			continue
		}

		if d.Dependencies == nil || len(*d.Dependencies) == 0 {
			continue
		}

		refName, ok := refToName[d.Ref]
		if !ok {
			slog.Warn("unresolved BOMRef in dependency list", "ref", util.LogSafe(d.Ref))
			continue
		}

		var deps []string
		for _, dep := range *d.Dependencies {
			depName, ok := refToName[dep]
			if !ok {
				slog.Warn("unresolved dependency BOMRef", "dep", util.LogSafe(dep))
				continue
			}
			deps = append(deps, depName)
		}

		dependency[refName] = deps
	}

	return dependency
}

func getCdxComponentInfo(input *[]cdx.Component, files []byte, filename string, names []string, refToName map[string]string, goComponents map[string]bool) (map[string]Component, file.QueryObservation, int, error) {
	componentInfo := make(map[string]Component)

	path, err := file.CopyAndCreate(file.FileInput{
		IsCDX: true,
		Data:  files,
	})
	if err != nil {
		return nil, file.QueryObservation{}, 0, fmt.Errorf("%w: preparing scan input: %w", ErrScanFailed, err)
	}

	defer func() {
		if err := file.Delete(path); err != nil {
			slog.Error("failed to delete file", "error", err, "filename", util.LogSafe(filename), "path", path)
		}
	}()

	vulnPkgs, observation, err := file.GetScanResult(path)
	if err != nil && !errors.Is(err, osvscanner.ErrVulnerabilitiesFound) {
		return nil, file.QueryObservation{}, 0, fmt.Errorf("%w: %w", ErrScanFailed, err)
	}

	rawMatchedFindings := 0
	reserved := componentNames(names)
	if input != nil {
		for _, c := range *input {
			identity := c.PackageURL
			if identity == "" {
				identity = c.Version
			}
			key := componentKey(c.Name, c.BOMRef, identity, reserved, componentInfo)
			if c.BOMRef != "" {
				refToName[c.BOMRef] = key
			}
			pkg := file.IdentifyPackage(c.Name, cdxScanVersion(c), c.PackageURL)
			if pkg.Name != "" {
				rawMatchedFindings += len(vulnPkgs[pkg].Vulnerabilities)
			}
			vulns := packageFindings(vulnPkgs, pkg)
			queryStatus, queryReason := classifyComponentQuery(c.PackageURL, cdxScanVersion(c), pkg, observation, len(vulns) > 0)
			var purlVersion string
			if locator, err := purl.FromString(c.PackageURL); err == nil {
				purlVersion = locator.Version
			}
			var installed *InstalledVersionEvidence
			if len(vulns) > 0 {
				installed = scannedInstalledVersion(pkg, c.Version, purlVersion)
			}
			if pkg.Ecosystem == "Go" && len(vulns) > 0 {
				goComponents[key] = true
			}
			displayVersion := cmp.Or(c.Version, pkg.Version)
			componentInfo[key] = Component{
				Name:             c.Name,
				Version:          displayVersion,
				EffectiveVersion: effectiveComponentVersion(displayVersion, cmp.Or(usableVersion(pkg.Version), usableVersion(purlVersion))),
				InstalledVersion: installed,
				VulnNumber:       len(vulns),
				Vulns:            vulns,
				Licences:         getCdxLicences(c.Licenses),
				QueryStatus:      queryStatus,
				QueryReason:      queryReason,
			}
		}
	}

	applyEPSS(componentInfo)

	return componentInfo, observation, rawMatchedFindings, nil
}

func getCdxLicences(input *cdx.Licenses) string {
	var licences strings.Builder

	if input == nil {
		return ""
	}

	for _, l := range *input {
		if l.License == nil {
			continue
		}

		if licences.Len() > 0 {
			licences.WriteString(", ")
		}

		if l.License.ID != "" {
			licences.WriteString(l.License.ID)
		} else if l.License.Name != "" {
			licences.WriteString(l.License.Name)
		}
	}

	return licences.String()
}

func flattenCdxComponents(flat []cdx.Component, components *[]cdx.Component) []cdx.Component {
	if components != nil {
		for _, component := range *components {
			flat = append(flat, component)
			flat = flattenCdxComponents(flat, component.Components)
		}
	}
	return flat
}

func cdxScanComponents(components *[]cdx.Component) *[]cdx.Component {
	if components == nil {
		return nil
	}
	scanned := components
	for i, component := range *components {
		version := cdxScanVersion(component)
		children := cdxScanComponents(component.Components)
		if version == component.Version && children == component.Components {
			continue
		}
		if scanned == components {
			clone := slices.Clone(*components)
			scanned = &clone
		}
		(*scanned)[i].Version = version
		(*scanned)[i].Components = children
	}
	return scanned
}

func cdxScanVersion(component cdx.Component) string {
	// SCALIBR already uses the PURL version when the declaration is empty.
	if component.Version != "" && usableVersion(component.Version) == "" {
		locator, err := purl.FromString(component.PackageURL)
		if err == nil && usableVersion(locator.Version) != "" {
			return locator.Version
		}
	}
	return component.Version
}

func cdxReportPackages(components []cdx.Component) []file.PackageVersion {
	packages := make([]file.PackageVersion, 0, len(components))
	for _, component := range components {
		packages = append(packages, file.IdentifyPackage(component.Name, cdxScanVersion(component), component.PackageURL))
	}
	return packages
}
