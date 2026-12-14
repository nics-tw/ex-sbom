// SPDX-License-Identifier: MIT

//go:build unit

package ssbom

import (
	"testing"
	"time"

	"ex-sbom/util/file"

	"github.com/stretchr/testify/require"
)

func TestReportSourceDistinguishesExactQueryCoverage(t *testing.T) {
	first := file.IdentifyPackage("log", "1.0.0", "pkg:npm/%40example/log@1.0.0")
	other := file.IdentifyPackage("log", "1.0.0", "pkg:npm/%40different/log@1.0.0")
	pypi := file.IdentifyPackage("log", "1.0.0", "pkg:pypi/log@1.0.0")
	require.Equal(t, "@example/log", first.Name)
	require.NotEqual(t, first, other)
	require.NotEqual(t, first, pypi)

	observation := file.QueryObservation{CompletedAt: time.Now(), Packages: map[file.PackageVersion]struct{}{first: {}}}
	components := map[string]Component{"log": {}}
	require.Equal(t, QueryCompleted, observedSource([]file.PackageVersion{first}, components, observation).Status)
	observation.MinimumFindings = 1
	require.Equal(t, QueryPartial, observedSource([]file.PackageVersion{first}, components, observation).Status)
	observation.MinimumFindings = 0
	for _, unconfirmed := range []file.PackageVersion{other, pypi, {}} {
		source := observedSource([]file.PackageVersion{first, unconfirmed}, map[string]Component{"first": {}, "second": {}}, observation)
		require.Equal(t, QueryPartial, source.Status)
		require.Equal(t, observation.CompletedAt, *source.QueriedAt)
	}
	require.Equal(t, QueryNotRun, observedSource([]file.PackageVersion{first}, components, file.QueryObservation{}).Status)
}

func TestObservedSourceWithRawCountHandlesDeduplication(t *testing.T) {
	first := file.IdentifyPackage("django", "3.2.0", "pkg:pypi/django@3.2.0")
	observation := file.QueryObservation{
		CompletedAt:     time.Now(),
		Packages:        map[file.PackageVersion]struct{}{first: {}},
		MinimumFindings: 3,
	}
	components := map[string]Component{
		"django": {Vulns: []Vuln{{ID: "CVE-2023-1234"}}},
	}
	// Stored count is 1 after deduplicating 3 raw OSV records -> still completed.
	require.Equal(t, QueryCompleted, observedSourceWithRawCount([]file.PackageVersion{first}, components, observation, 3).Status)
	// If raw findings are still below MinimumFindings, status remains partial.
	require.Equal(t, QueryPartial, observedSourceWithRawCount([]file.PackageVersion{first}, components, observation, 2).Status)
}

func TestClassifyComponentQuery(t *testing.T) {
	completedPkg := file.IdentifyPackage("express", "4.18.0", "pkg:npm/express@4.18.0")
	observation := file.QueryObservation{
		CompletedAt: time.Now(),
		Packages:    map[file.PackageVersion]struct{}{completedPkg: {}},
	}

	status, reason := classifyComponentQuery("pkg:npm/express@4.18.0", "4.18.0", completedPkg, observation, false)
	require.Equal(t, QueryCompleted, status)
	require.Empty(t, reason)

	status, reason = classifyComponentQuery("", "1.0.0", file.PackageVersion{}, observation, false)
	require.Equal(t, QueryNotRun, status)
	require.Equal(t, QueryReasonMissingPURL, reason)

	status, reason = classifyComponentQuery("not-a-purl", "1.0.0", file.PackageVersion{}, observation, false)
	require.Equal(t, QueryNotRun, status)
	require.Equal(t, QueryReasonInvalidPURL, reason)

	status, reason = classifyComponentQuery("pkg:npm/left-pad", "", file.PackageVersion{}, observation, false)
	require.Equal(t, QueryNotRun, status)
	require.Equal(t, QueryReasonMissingVersion, reason)

	status, reason = classifyComponentQuery("pkg:generic/foo@1.0.0", "1.0.0", file.PackageVersion{}, observation, false)
	require.Equal(t, QueryNotRun, status)
	require.Equal(t, QueryReasonUnsupportedEcosystem, reason)

	unqueriedPkg := file.IdentifyPackage("lodash", "4.17.20", "pkg:npm/lodash@4.17.20")
	status, reason = classifyComponentQuery("pkg:npm/lodash@4.17.20", "4.17.20", unqueriedPkg, file.QueryObservation{}, false)
	require.Equal(t, QueryNotRun, status)
	require.Equal(t, QueryReasonNotQueried, reason)
}

func TestReportSourceDoesNotChangeAnalysisHash(t *testing.T) {
	sbom := FormattedSBOM{Components: []string{"example"}}
	legacy := HashSBOM(sbom)
	first := time.Date(2026, 11, 22, 1, 0, 0, 0, time.UTC)
	second := first.Add(time.Minute)
	sbom.ReportSource = &ReportSource{FileName: "first.json", Status: QueryCompleted, QueriedAt: &first}
	require.Equal(t, legacy, HashSBOM(sbom))
	sbom.ReportSource = &ReportSource{FileName: "second.json", Status: QueryPartial, QueriedAt: &second}
	require.Equal(t, legacy, HashSBOM(sbom))
}
