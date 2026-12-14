// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

package ssbom

import (
	"cmp"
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

	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scanner/v2/pkg/osvscanner"
	"github.com/spdx/tools-golang/spdx"
	"github.com/spdx/tools-golang/spdx/v2/common"
)

const (
	documentID         = "DOCUMENT"
	documentRootPrefix = "DocumentRoot-"
	filePrefix         = "File-"
	spdxNoAssertion    = "NOASSERTION"
	spdxNone           = "NONE"
)

func buildSPDXResult(document *spdx.Document, rawData []byte, name string) (FormattedSBOM, string, error) {
	names := getSpdxComponents(*document)
	refToName := getSpdxIdentifierToName(*document)
	goComponents := make(map[string]bool)
	componentInfo, observation, rawFindings, err := getSpdxComponentInfo(*document, rawData, name, names, refToName, goComponents)
	if err != nil {
		return FormattedSBOM{}, "", err
	}

	dependency := getSpdxDep(*document, refToName)
	dependencyLevel := getSpdxDependencyDepthMap(*document, refToName)
	bom := FormattedSBOM{
		Components:        slices.AppendSeq(make([]string, 0, len(componentInfo)), maps.Keys(componentInfo)),
		DependencyLevel:   dependencyLevel,
		Dependency:        dependency,
		ReverseDependency: getReverseDep(dependency),
		ComponentToLevel:  getComponentToLevel(dependencyLevel),
		ComponentInfo:     componentInfo,
		ReportSource:      observedSourceWithRawCount(spdxReportPackages(document), componentInfo, observation, rawFindings),
	}

	bom.ReportSource.GoComponents = goComponents
	hasDepInfo := len(dependency) > 0
	bom.ReportSource.HasDependencyInfo = &hasDepInfo
	compWithVuln := []string{}
	for compName, info := range bom.ComponentInfo {
		if info.VulnNumber > 0 {
			compWithVuln = append(compWithVuln, compName)
		}
	}

	affecteds := []string{}
	for _, compName := range compWithVuln {
		affected := getAffecteds(compName, bom.ReverseDependency)
		if len(affected) > 0 {
			affecteds = append(affecteds, affected...)
		}
	}

	distinct := util.StringSlice(affecteds)
	for _, compName := range distinct {
		componentInfo := bom.ComponentInfo[compName]
		componentInfo.ContainsVulnDep = true
		bom.ComponentInfo[compName] = componentInfo
	}

	sortFormattedSBOM(&bom)
	sha256Hash := HashSBOM(bom)

	return bom, sha256Hash, nil
}

func (s *Service) ProcessSPDX(projectID domain.ProjectID, name domain.Version, document *spdx.Document, rawData []byte) error {
	if document == nil {
		return nil
	}

	final, sha256Hash, err := buildSPDXResult(document, rawData, name)
	if err != nil {
		return err
	}

	unlock := s.cache.LockProject(projectID)
	if err := s.repo.CreateSBOM(projectID, name, final, spdxTimestamp(document), sha256Hash); err != nil {
		slog.Error("Failed to save SBOM to DB", "error", err)
	} else {
		s.cache.setPersisted(projectID, name, final, sha256Hash)
	}
	unlock()

	slog.Info(
		"Process SPDX-formatted SBOM successfully",
		"name", util.LogSafe(name),
		"numbers of components", len(final.Components),
		"total levels", fmt.Sprintf("%d", len(final.DependencyLevel)),
	)

	return nil
}

func spdxTimestamp(doc *spdx.Document) time.Time {
	if doc.CreationInfo == nil {
		return time.Time{}
	}
	timestamp, _ := time.Parse(time.RFC3339, doc.CreationInfo.Created)
	return timestamp
}

func (s *Service) PreviewSPDX(document *spdx.Document, rawData []byte) (FormattedSBOM, string, error) {
	if document == nil {
		return FormattedSBOM{}, "", nil
	}
	return buildSPDXResult(document, rawData, "preview")
}

// getSpdxDependencyDepthMap builds the dependency graph and computes depth levels
// entirely with SPDX package IDs, and only converts them to display names at the end.
// This keeps the topology correct even when a package's SPDX ID differs from its name.
func getSpdxDependencyDepthMap(sbom spdx.Document, nameMap map[string]string) map[int][]string {
	graph := make(map[string][]string)
	inDegree := make(map[string]int)
	allNodes := make(map[string]bool)

	if len(sbom.Relationships) == 0 {
		return nil
	}

	// nameMap keys are raw SPDX identifiers; graph nodes are trimmed, so align them here
	idToName := make(map[string]string, len(nameMap))
	for id, name := range nameMap {
		idToName[trimSPDXPrefix(id)] = name
	}

	for _, d := range sbom.Relationships {
		refAStr := trimSPDXPrefix(getRefIDStr(d.RefA))
		refBStr := trimSPDXPrefix(getRefIDStr(d.RefB))

		if isGeneratedRoot(refAStr) || isGeneratedRoot(refBStr) {
			continue
		}
		if isSPDXSpecialValue(refAStr) || isSPDXSpecialValue(refBStr) {
			continue
		}

		graph[refAStr] = append(graph[refAStr], refBStr)
		inDegree[refBStr]++
		allNodes[refAStr] = true
		allNodes[refBStr] = true
	}

	var roots []string

	for node := range allNodes {
		if inDegree[node] == 0 {
			roots = append(roots, node)
		}
	}

	depthMap := make(map[string]int)
	visiting := make(map[string]bool)

	var dfs func(node string, depth int)
	dfs = func(node string, depth int) {
		if visiting[node] {
			return
		}
		// Memoization: an equal or deeper visit already propagated through this
		// subtree, so revisiting cannot improve any depth. Without this check,
		// reconverging branches make the traversal exponential.
		if current, seen := depthMap[node]; seen && depth <= current {
			return
		}
		depthMap[node] = depth
		visiting[node] = true
		for _, neighbor := range graph[node] {
			dfs(neighbor, depth+1)
		}
		visiting[node] = false
	}

	for _, root := range roots {
		dfs(root, 0)
	}

	result := make(map[int][]string)

	for node, depth := range depthMap {
		result[depth] = append(result[depth], node)
	}

	// packages that never appear in any traversed relationship (e.g. isolated
	// components, or components only related to the generated root) are roots
	for id := range idToName {
		if _, ok := depthMap[id]; !ok {
			result[0] = append(result[0], id)
		}
	}

	convertedResult := make(map[int][]string)

	for level, components := range result {
		for _, component := range components {
			if name, ok := idToName[component]; ok {
				convertedResult[level] = append(convertedResult[level], name)
			}
		}
	}

	return convertedResult
}

func getSpdxComponents(input spdx.Document) []string {
	components := []string{}

	for _, p := range input.Packages {
		if p.PackageSPDXIdentifier != "" && !isGeneratedRoot(string(p.PackageSPDXIdentifier)) {
			components = append(components, p.PackageName)
		}
	}

	return components
}

func getSpdxIdentifierToName(input spdx.Document) map[string]string {
	components := make(map[string]string)

	for _, p := range input.Packages {
		if p.PackageSPDXIdentifier != "" && !isGeneratedRoot(string(p.PackageSPDXIdentifier)) {
			components[string(p.PackageSPDXIdentifier)] = p.PackageName
		}
	}

	return components
}

func getSpdxDep(input spdx.Document, nameMap map[string]string) map[string][]string {
	dependency := make(map[string][]string)

	if len(input.Relationships) != 0 {
		for _, r := range input.Relationships {
			refA := trimSPDXPrefix(getRefIDStr(r.RefA))
			refB := trimSPDXPrefix(getRefIDStr(r.RefB))

			if isGeneratedRoot(refA) || isGeneratedRoot(refB) {
				continue
			}
			if isSPDXSpecialValue(refA) || isSPDXSpecialValue(refB) {
				continue
			}

			nameA, ok := nameMap[getRefIDStr(r.RefA)]
			if !ok {
				slog.Error("failed to get name from refA", "refA", util.LogSafe(refA))

				continue
			}

			nameB, ok := nameMap[getRefIDStr(r.RefB)]
			if !ok {
				slog.Error("failed to get name from refB", "refB", util.LogSafe(refB))

				continue
			}

			dependency[nameA] = append(dependency[nameA], nameB)
		}
	}

	return dependency
}

func getSpdxComponentInfo(input spdx.Document, files []byte, filename string, names []string, refToName map[string]string, goComponents map[string]bool) (map[string]Component, file.QueryObservation, int, error) {
	var result = make(map[string]Component)

	path, err := file.CopyAndCreate(file.FileInput{
		IsCDX: false,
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
	for _, p := range input.Packages {
		ref := string(p.PackageSPDXIdentifier)
		if ref != "" && !isGeneratedRoot(ref) {
			key := componentKey(p.PackageName, ref, p.PackageVersion, reserved, result)
			refToName[ref] = key
			pkg, locators := spdxReportPackage(p)
			if pkg.Name != "" {
				rawMatchedFindings += len(vulnPkgs[pkg].Vulnerabilities)
			}
			vulns := packageFindings(vulnPkgs, pkg)
			locatorStr := spdxRawPURL(p, locators)
			queryStatus, queryReason := classifyComponentQuery(locatorStr, p.PackageVersion, pkg, observation, len(vulns) > 0)
			var installed *InstalledVersionEvidence
			if len(vulns) > 0 {
				installed = scannedInstalledVersion(pkg, p.PackageVersion)
				if installed != nil && installed.Confirmed {
					installed.Confirmed = spdxLocatorsAgree(installed, locators)
				}
			}
			if pkg.Ecosystem == "Go" && len(vulns) > 0 {
				goComponents[key] = true
			}
			var purlVersion string
			if len(locators) > 0 {
				purlVersion = locators[len(locators)-1].Version
			}
			displayVersion := cmp.Or(p.PackageVersion, pkg.Version)
			result[key] = Component{
				Name:             p.PackageName,
				Version:          displayVersion,
				EffectiveVersion: effectiveComponentVersion(displayVersion, cmp.Or(usableVersion(pkg.Version), usableVersion(purlVersion))),
				InstalledVersion: installed,
				VulnNumber:       len(vulns),
				Vulns:            vulns,
				Licences:         getSpdxLicences(p.PackageLicenseDeclared),
				QueryStatus:      queryStatus,
				QueryReason:      queryReason,
			}
		}
	}

	applyEPSS(result)

	return result, observation, rawMatchedFindings, nil
}

// the implement of the common.DocElementID interface containing three possible ID
// in these case we only apply the one that only exists as the unique ID for the purpose of handy mapping
func getRefIDStr(input common.DocElementID) string {
	if len(input.DocumentRefID) > 0 {
		return string(input.DocumentRefID)
	} else if len(input.ElementRefID) > 0 {
		return string(input.ElementRefID)
	} else if len(input.SpecialID) > 0 {
		return input.SpecialID
	}

	return ""
}

// for the original SPDX file, the SPDXREFID will contain two kinds of prefix
// 1. SPDXRef-: the one that is used for the component itself
// 2. DocumentRef-: the one that is used for the ducumentation itself
// but on the other hand, while processing other util, it will trim these prefix if existing
// since not all columns performed the same pattern(and most of them applied with the one witout prefix)
// this util function is for aligning the pattern in using unique id for SPDX document
func trimSPDXPrefix(input string) string {
	if strings.HasPrefix(input, "SPDXRef-") {
		return strings.TrimPrefix(input, "SPDXRef-")
	}

	if strings.HasPrefix(input, "DocumentRef-") {
		return strings.TrimPrefix(input, "DocumentRef-")
	}

	return input
}

// default spdx document will consider the document itself as a component
// for better understanding and preventing confusion, we will ignore it as default
func isGeneratedRoot(input string) bool {
	return input == documentID || strings.HasPrefix(input, documentRootPrefix) || strings.HasPrefix(input, filePrefix)
}

// isSPDXSpecialValue returns true for SPDX special values that are not real package references.
func isSPDXSpecialValue(input string) bool {
	return input == spdxNoAssertion || input == spdxNone
}

func getSpdxLicences(licenceInfo string) string {
	if len(licenceInfo) == 0 || licenceInfo == "NOASSERTION" {
		return licenceInfo
	}

	return licenceInfo
}

func spdxReportPackages(document *spdx.Document) []file.PackageVersion {
	packages := make([]file.PackageVersion, 0, len(document.Packages))
	for _, pkg := range document.Packages {
		if pkg.PackageSPDXIdentifier == "" || isGeneratedRoot(string(pkg.PackageSPDXIdentifier)) {
			continue
		}
		identity, _ := spdxReportPackage(pkg)
		packages = append(packages, identity)
	}
	return packages
}

func spdxReportPackage(pkg *spdx.Package) (file.PackageVersion, []purl.PackageURL) {
	var locators []purl.PackageURL
	for _, ref := range pkg.PackageExternalReferences {
		if ref == nil || (ref.RefType != "purl" && ref.RefType != "http://spdx.org/rdf/references/purl") {
			continue
		}
		if parsed, err := purl.FromString(ref.Locator); err == nil {
			locators = append(locators, parsed)
		}
	}
	if len(locators) == 0 {
		return file.PackageVersion{}, nil
	}
	// SCALIBR uses the last parseable PURL.
	chosen := locators[len(locators)-1]
	version := cmp.Or(chosen.Version, pkg.PackageVersion)
	return file.IdentifyPackage(chosen.Name, version, chosen.String()), locators
}

func spdxRawPURL(pkg *spdx.Package, locators []purl.PackageURL) string {
	if len(locators) > 0 {
		return locators[len(locators)-1].String()
	}
	for _, ref := range pkg.PackageExternalReferences {
		if ref != nil && (ref.RefType == "purl" || ref.RefType == "http://spdx.org/rdf/references/purl") && strings.TrimSpace(ref.Locator) != "" {
			return ref.Locator
		}
	}
	return ""
}

func spdxLocatorsAgree(installed *InstalledVersionEvidence, locators []purl.PackageURL) bool {
	for _, locator := range locators {
		version := usableVersion(locator.Version)
		identity := file.IdentifyPackage(locator.Name, cmp.Or(version, installed.Version), locator.String())
		if identity.Name == "" {
			continue
		}
		if identity.Name != installed.Package || identity.Ecosystem != installed.Ecosystem ||
			(version != "" && !sameInstalledVersion(installed.Ecosystem, version, installed.Version)) {
			return false
		}
	}
	return true
}
