// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

//go:build unit

package ssbom

import (
	"sort"
	"testing"

	"ex-sbom/internal/domain"
	"ex-sbom/util/file"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"github.com/stretchr/testify/assert"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestFindNearestVersions(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		versions []string
		expected []string
	}{
		{
			name:     "in same big version and higher one",
			target:   "2.3.45",
			versions: []string{"1.2.3", "2.4.5", "4.77.8", "67.8.9"},
			expected: []string{"2.4.5", "4.77.8"},
		},
		{
			name:     "in same big version",
			target:   "2.3.45",
			versions: []string{"2.3.46", "2.4.47"},
			expected: []string{"2.3.46"},
		},
		{
			name:     "all older versions",
			target:   "2.3.45",
			versions: []string{"1.2.3"},
			expected: []string{},
		},
		{
			name:     "non-well-formatted versions",
			target:   "2.3.45-beta",
			versions: []string{"2.3.46", "2.4.47"},
			expected: []string{"2.3.46"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := findNearestVersions(tt.target, tt.versions)
			if !assert.ElementsMatch(t, tt.expected, result) {
				t.Errorf("findNearestVersions() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestBuildVulnsFixVersionsIgnoreScannerOrder(t *testing.T) {
	makeVulns := func(candidates ...string) []Vuln {
		var events []*osvschema.Event
		for _, candidate := range candidates {
			events = append(events, &osvschema.Event{Fixed: candidate})
		}
		return buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{{
			Affected: []*osvschema.Affected{{Ranges: []*osvschema.Range{{Events: events}}}},
		}}}, "1.0", nil)
	}

	forward := makeVulns("3.0", "1.2-b", "2.0", "1.2-a")
	reversed := makeVulns("1.2-a", "2.0", "1.2-b", "3.0")
	assert.Equal(t, forward, reversed)
	if assert.Len(t, forward, 1) {
		assert.Equal(t, []string{"1.2-a", "1.2-b", "2.0", "3.0"}, forward[0].FixVersions)
		assert.Equal(t, "1.2-a, 2.0", forward[0].SuggestFixVersion)
		assert.Equal(t, "1.2-b, 3.0", forward[0].OtherFixVersions)
	}
}

func TestParseVersion(t *testing.T) {
	tests := []struct {
		name     string
		version  string
		expected version
	}{
		{
			name:    "valid version",
			version: "1.2.3",
			expected: version{
				Original: "1.2.3",
				Parts:    []int{1, 2, 3},
			},
		},
		{
			name:    "valid version with postfix",
			version: "1.2.3-beta",
			expected: version{
				Original: "1.2.3-beta",
				Parts:    []int{1, 2, 3},
			},
		},
		{
			name:    "prefix v in version",
			version: "v1.2.3",
			expected: version{
				Original: "1.2.3",
				Parts:    []int{1, 2, 3},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseVersion(tt.version)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("parseVersion(%s) = %v, want %v", tt.version, result, tt.expected)
			}
		})
	}
}

func TestCompareVersions(t *testing.T) {
	tests := []struct {
		name     string
		v1       string
		v2       string
		expected int
	}{
		{
			name:     "equal versions",
			v1:       "1.2.3",
			v2:       "1.2.3",
			expected: 0,
		},
		{
			name:     "v1 is less than v2",
			v1:       "1.2.3",
			v2:       "1.2.4",
			expected: -1,
		},
		{
			name:     "v1 is greater than v2",
			v1:       "1.2.4",
			v2:       "1.2.3",
			expected: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v1 := parseVersion(tt.v1)
			v2 := parseVersion(tt.v2)

			result := compareVersions(v1, v2)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("compareVersions(%s, %s) = %d, want %d", tt.v1, tt.v2, result, tt.expected)
			}
		})
	}
}

func TestGetDiff(t *testing.T) {
	tests := []struct {
		name     string
		a        []string
		b        []string
		expected []string
	}{
		{
			name:     "no changes",
			a:        []string{"1.2.3", "1.2.4"},
			b:        []string{"1.2.3", "1.2.4"},
			expected: []string{},
		},
		{
			name:     "sub have new element",
			a:        []string{"1.2.3"},
			b:        []string{"1.2.3", "1.2.4"},
			expected: []string{},
		},
		{
			name:     "objects have different elements",
			a:        []string{"1.2.3", "1.2.4"},
			b:        []string{"1.2.3"},
			expected: []string{"1.2.4"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getDiff(tt.a, tt.b)
			if !assert.ElementsMatch(t, tt.expected, result) {
				t.Errorf("getDiff() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetRootComponents(t *testing.T) {
	tests := []struct {
		name     string
		allComps []string
		dep      map[int][]string
		expected []string
	}{
		{
			name:     "one root component",
			allComps: []string{"a", "b", "c", "d"},
			dep: map[int][]string{
				1: {"b", "c"},
				2: {"d"},
			},
			expected: []string{"a"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getRootComponents(tt.allComps, tt.dep)
			if !assert.ElementsMatch(t, tt.expected, result) {
				t.Errorf("getRootComponents() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetSuggestFixVersions(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		versions [][]string // Changed from []string to [][]string
		expected string
	}{
		{
			name:     "single array",
			target:   "1.2.3",
			versions: [][]string{{"1.2.4", "1.3.0", "2.0.0"}},
			expected: "1.2.4",
		},
		{
			name:     "trim older versions",
			target:   "1.2.3",
			versions: [][]string{{"0.2.2"}},
			expected: "",
		},
		{
			name:     "suggest breaking change version",
			target:   "1.2.3",
			versions: [][]string{{"2.0.0", "3.0.0"}},
			expected: "2.0.0",
		},
		{
			name:     "multiple version arrays",
			target:   "1.2.3",
			versions: [][]string{{"1.3.0", "1.4.0"}, {"2.0.0", "3.0.0"}},
			expected: "2.0.0", // Highest from the smallest of each array
		},
		{
			name:     "mixed version arrays with different orders",
			target:   "1.2.3",
			versions: [][]string{{"2.0.0", "1.3.0"}, {"1.2.5", "1.2.4"}},
			expected: "1.3.0", // 1.3.0 > 1.2.4
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Use unpacking operator to pass multiple slices
			result := GetSuggestFixVersions(tt.target, tt.versions...)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("getSuggestFixVersions() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestIsBreakingChange(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		suggest  string
		expected bool
	}{
		{
			name:     "breaking change",
			target:   "1.2.3",
			suggest:  "2.0.0",
			expected: true,
		},
		{
			name:     "not breaking change",
			target:   "1.2.3",
			suggest:  "1.2.4",
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsBreakingChange(tt.target, tt.suggest)
			if result != tt.expected {
				t.Errorf("IsBreakingChange(%s, %s) = %v, want %v", tt.target, tt.suggest, result, tt.expected)
			}
		})
	}
}

func TestHasSevereVuln(t *testing.T) {
	tests := []struct {
		name     string
		vulns    []Vuln
		expected bool
	}{
		{
			name:     "has severe vuln",
			vulns:    []Vuln{{CVSSScore: "1.0"}},
			expected: false,
		},
		{
			name:     "has severe vuln with CVSS score",
			vulns:    []Vuln{{CVSSScore: "7.5"}},
			expected: true,
		},
		{
			name: "multiple vulns with one severe",
			vulns: []Vuln{
				{CVSSScore: "4.0"},
				{CVSSScore: "9.0"},
			},
			expected: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := HasSevereVuln(tt.vulns)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("HasSevereVuln() = %v, want %v", result, tt.expected)
			}
		})
	}

}

func TestIsSevereVuln(t *testing.T) {
	tests := []struct {
		name     string
		vuln     Vuln
		expected bool
	}{
		{
			name:     "severe vuln",
			vuln:     Vuln{CVSSScore: "7.5"},
			expected: true,
		},
		{
			name:     "non-severe vuln",
			vuln:     Vuln{CVSSScore: "4.0"},
			expected: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := IsSevereVuln(tt.vuln)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("IsSevereVuln() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetAffecteds(t *testing.T) {
	tests := []struct {
		name              string
		component         string
		reverseDependency map[string][]string
		expected          []string
	}{
		{
			name:              "no dependents",
			component:         "isolated",
			reverseDependency: map[string][]string{},
			expected:          []string{},
		},
		{
			name:      "direct dependents only",
			component: "base",
			reverseDependency: map[string][]string{
				"base": {"app1", "app2"},
			},
			expected: []string{"app1", "app2"},
		},
		{
			name:      "direct and indirect dependents",
			component: "lib",
			reverseDependency: map[string][]string{
				"lib":   {"util1", "util2"},
				"util1": {"app1", "app2"},
				"util2": {"app3"},
			},
			expected: []string{"util1", "util2", "app1", "app2", "app3"},
		},
		{
			name:      "multiple dependency paths",
			component: "core",
			reverseDependency: map[string][]string{
				"core":  {"lib1", "lib2"},
				"lib1":  {"app1", "app2"},
				"lib2":  {"app2", "app3"}, // app2 depends on both lib1 and lib2
				"app3":  {"plugin1"},
				"app1":  {"plugin2"},
				"other": {"unrelated"},
			},
			expected: []string{"lib1", "lib2", "app1", "app2", "app3", "plugin1", "plugin2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getAffecteds(tt.component, tt.reverseDependency)

			// Sort both slices for deterministic comparison
			sort.Strings(result)
			sort.Strings(tt.expected)

			if !assert.ElementsMatch(t, tt.expected, result) {
				t.Errorf("getAffecteds() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetReverseDep(t *testing.T) {
	tests := []struct {
		name       string
		dependency map[string][]string
		expected   map[string][]string
	}{
		{
			name:       "empty dependency map",
			dependency: map[string][]string{},
			expected:   map[string][]string{},
		},
		{
			name: "simple dependency map",
			dependency: map[string][]string{
				"A": {"B", "C"},
			},
			expected: map[string][]string{
				"B": {"A"},
				"C": {"A"},
			},
		},
		{
			name: "complex dependency map",
			dependency: map[string][]string{
				"A": {"B", "C"},
				"B": {"D"},
				"E": {"C", "F"},
			},
			expected: map[string][]string{
				"B": {"A"},
				"C": {"A", "E"},
				"D": {"B"},
				"F": {"E"},
			},
		},
		{
			name: "component with multiple dependents",
			dependency: map[string][]string{
				"app1": {"lib1"},
				"app2": {"lib1"},
				"app3": {"lib1"},
			},
			expected: map[string][]string{
				"lib1": {"app1", "app2", "app3"},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getReverseDep(tt.dependency)

			// Check maps have same number of keys
			assert.Equal(t, len(tt.expected), len(result))

			// For each key, check values
			for k, expectedSlice := range tt.expected {
				resultSlice, ok := result[k]
				assert.True(t, ok, "Expected key %s not found in result", k)
				assert.ElementsMatch(t, expectedSlice, resultSlice, "Values for key %s don't match", k)
			}
		})
	}
}

func TestGetAllFixVersions(t *testing.T) {
	tests := []struct {
		name     string
		vuln     *osvschema.Vulnerability
		identity *file.PackageVersion
		expected []string
	}{
		{
			name:     "empty vulnerability",
			vuln:     &osvschema.Vulnerability{},
			expected: []string{},
		},
		{
			name: "single fixed version",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "1.2.3"},
								},
							},
						},
					},
				},
			},
			expected: []string{"1.2.3"},
		},
		{
			name: "multiple fixed versions",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "1.2.3"},
									{Fixed: "2.0.0"},
								},
							},
						},
					},
				},
			},
			expected: []string{"1.2.3", "2.0.0"},
		},
		{
			name: "duplicate fixed versions",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "1.2.3"},
									{Fixed: "1.2.3"}, // Duplicate
								},
							},
						},
					},
				},
			},
			expected: []string{"1.2.3"}, // Should only appear once
		},
		{
			name: "multiple affected packages with different fixed versions",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Package: &osvschema.Package{Ecosystem: "npm", Name: "pkg-a"},
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "1.2.3"},
								},
							},
						},
					},
					{
						Package: &osvschema.Package{Ecosystem: "npm", Name: "pkg-b"},
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "4.5.6"},
								},
							},
						},
					},
				},
			},
			identity: &file.PackageVersion{Ecosystem: "npm", Name: "pkg-a", Version: "1.0.0"},
			expected: []string{"1.2.3"},
		},
		{
			name: "Go advisory filters out stdlib versions for golang.org/x/net",
			vuln: &osvschema.Vulnerability{
				Id: "GO-2022-0236",
				Affected: []*osvschema.Affected{
					{
						Package: &osvschema.Package{Ecosystem: "Go", Name: "stdlib"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "1.15.12"}, {Fixed: "1.16.4"}}},
						},
					},
					{
						Package: &osvschema.Package{Ecosystem: "Go", Name: "golang.org/x/net"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "0.0.0-20210428140749-89ef3d95e781"}}},
						},
					},
				},
			},
			identity: &file.PackageVersion{Ecosystem: "Go", Name: "golang.org/x/net", Version: "0.0.0-20200707034311-ab3426394381"},
			expected: []string{"0.0.0-20210428140749-89ef3d95e781"},
		},
		{
			name: "PyPI advisory matches normalized package name",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Package: &osvschema.Package{Ecosystem: "PyPI", Name: "PyYAML"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "5.4"}}},
						},
					},
					{
						Package: &osvschema.Package{Ecosystem: "npm", Name: "pyyaml"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "9.9.9"}}},
						},
					},
				},
			},
			identity: &file.PackageVersion{Ecosystem: "PyPI", Name: "pyyaml", Version: "5.3"},
			expected: []string{"5.4"},
		},
		{
			name: "NuGet advisory matches package ID case-insensitively",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Package: &osvschema.Package{Ecosystem: "NuGet", Name: "newtonsoft.json"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "13.0.1"}}},
						},
					},
					{
						Package: &osvschema.Package{Ecosystem: "NuGet", Name: "Other.Pkg"},
						Ranges: []*osvschema.Range{
							{Events: []*osvschema.Event{{Fixed: "9.9.9"}}},
						},
					},
				},
			},
			identity: &file.PackageVersion{Ecosystem: "NuGet", Name: "Newtonsoft.Json", Version: "12.0.3"},
			expected: []string{"13.0.1"},
		},
		{
			name: "complex nested structure",
			vuln: &osvschema.Vulnerability{
				Affected: []*osvschema.Affected{
					{
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "1.2.3"},
								},
							},
							{
								Events: []*osvschema.Event{
									{Fixed: "2.3.4"},
									{Fixed: ""}, // Empty fixed version
								},
							},
						},
					},
					{
						Ranges: []*osvschema.Range{
							{
								Events: []*osvschema.Event{
									{Fixed: "3.4.5"},
									{Fixed: "1.2.3"}, // Duplicate across packages
								},
							},
						},
					},
				},
			},
			expected: []string{"1.2.3", "2.3.4", "3.4.5"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getAllFixVersions(tt.vuln, tt.identity)

			// Sort both slices for consistent comparison
			sort.Strings(result)
			sort.Strings(tt.expected)

			if !assert.ElementsMatch(t, tt.expected, result) {
				t.Errorf("getAllFixVersions() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestGetVersionString(t *testing.T) {
	tests := []struct {
		name     string
		versions []string
		expected string
	}{
		{
			name:     "single version",
			versions: []string{"1.2.3"},
			expected: "1.2.3",
		},
		{
			name:     "multiple versions",
			versions: []string{"1.2.3", "2.3.4"},
			expected: "1.2.3, 2.3.4",
		},
		{
			name:     "empty versions",
			versions: []string{},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getVersionString(tt.versions)
			if !assert.Equal(t, tt.expected, result) {
				t.Errorf("getVersionString() = %v, want %v", result, tt.expected)
			}
		})
	}
}

func TestBuildVulns(t *testing.T) {
	// Setup test data
	mockVulnMap := map[string]models.PackageVulns{
		"package1": {
			Vulnerabilities: []*osvschema.Vulnerability{
				{
					Id:      "CVE-2023-1234",
					Summary: "Test vulnerability 1",
					Details: "Details for test vulnerability 1",
					Aliases: []string{"CVE-2023-1234", "GHSA-1234"},
					Affected: []*osvschema.Affected{
						{
							Ranges: []*osvschema.Range{
								{
									Events: []*osvschema.Event{
										{Fixed: "1.2.4"},
										{Fixed: "2.0.0"},
									},
								},
							},
						},
					},
				},
			},
			Groups: []models.GroupInfo{
				{
					IDs:         []string{"CVE-2023-1234"},
					MaxSeverity: "7.5",
				},
			},
		},
		"package2": {
			Vulnerabilities: []*osvschema.Vulnerability{
				{
					Id:      "CVE-2023-5678",
					Summary: "Test vulnerability 2",
					Details: "Details for test vulnerability 2",
					Aliases: []string{"CVE-2023-5678", "GHSA-5678"},
					Affected: []*osvschema.Affected{
						{
							Ranges: []*osvschema.Range{
								{
									Events: []*osvschema.Event{
										{Fixed: "2.3.0"},
									},
								},
							},
						},
					},
				},
				{
					Id:      "CVE-2023-9012",
					Summary: "Test vulnerability 3",
					Details: "Details for test vulnerability 3",
					Aliases: []string{"CVE-2023-9012", "GHSA-9012"},
					Affected: []*osvschema.Affected{
						{
							Ranges: []*osvschema.Range{
								{
									Events: []*osvschema.Event{
										{Fixed: "3.0.0"},
										{Fixed: "2.5.0"},
									},
								},
							},
						},
					},
				},
			},
			Groups: []models.GroupInfo{
				{
					IDs:         []string{"CVE-2023-5678"},
					MaxSeverity: "4.5",
				},
				{
					IDs:         []string{"CVE-2023-9012"},
					MaxSeverity: "8.0",
				},
			},
		},
		"package3": {
			Vulnerabilities: []*osvschema.Vulnerability{},
			Groups:          []models.GroupInfo{},
		},
	}

	tests := []struct {
		name          string
		packageName   string
		packageVer    string
		expectedCount int
		checkDetails  bool
	}{
		{
			name:          "package with one vulnerability",
			packageName:   "package1",
			packageVer:    "1.2.3",
			expectedCount: 1,
			checkDetails:  true,
		},
		{
			name:          "package with multiple vulnerabilities",
			packageName:   "package2",
			packageVer:    "2.0.0",
			expectedCount: 2,
			checkDetails:  true,
		},
		{
			name:          "package with no vulnerabilities",
			packageName:   "package3",
			packageVer:    "1.0.0",
			expectedCount: 0,
			checkDetails:  false,
		},
		{
			name:          "package not in vulnerability map",
			packageName:   "nonexistent",
			packageVer:    "1.0.0",
			expectedCount: 0,
			checkDetails:  false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := buildVulns(mockVulnMap[tt.packageName], tt.packageVer, nil)

			// Check the length of result
			assert.Equal(t, tt.expectedCount, len(result))

			if tt.checkDetails {
				// Check if the result contains the expected vulnerabilities
				switch tt.packageName {
				case "package1":
					assert.Equal(t, "CVE-2023-1234", result[0].ID)
					assert.Equal(t, "Test vulnerability 1", result[0].Summary)
					assert.Equal(t, "Details for test vulnerability 1", result[0].Details)
					assert.Equal(t, "7.5", result[0].CVSSScore)
					assert.Contains(t, result[0].FixVersions, "1.2.4")
					assert.Contains(t, result[0].FixVersions, "2.0.0")

				case "package2":
					// Check first vulnerability
					assert.Equal(t, "CVE-2023-5678", result[0].ID)
					assert.Equal(t, "4.5", result[0].CVSSScore)
					assert.Contains(t, result[0].FixVersions, "2.3.0")

					// Check second vulnerability
					assert.Equal(t, "CVE-2023-9012", result[1].ID)
					assert.Equal(t, "8.0", result[1].CVSSScore)
					assert.Contains(t, result[1].FixVersions, "3.0.0")
					assert.Contains(t, result[1].FixVersions, "2.5.0")

					// Check suggestion logic
					if tt.packageVer == "2.0.0" {
						assert.Equal(t, "2.3.0", result[0].SuggestFixVersion)
						assert.Equal(t, "2.5.0, 3.0.0", result[1].SuggestFixVersion)
					}
				}
			} else if tt.expectedCount == 0 {
				// For packages with no vulns or nonexistent packages
				assert.Nil(t, result)
			}
		})
	}
}

func TestBuildVulns_DeduplicatesByCVE(t *testing.T) {
	ghsa := &osvschema.Vulnerability{
		Id:      "GHSA-abcd-1234-efgh",
		Summary: "Short summary",
		Details: "GHSA details text that is more descriptive",
		Aliases: []string{"CVE-2023-1234"},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{
					structpb.NewStringValue("CWE-79"),
				}}),
			},
		},
		Severity: []*osvschema.Severity{
			{Type: osvschema.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}, // 7.5
		},
		References: []*osvschema.Reference{
			{Type: osvschema.Reference_ADVISORY, Url: "https://github.com/advisories/GHSA-abcd-1234-efgh"},
		},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Ecosystem: "PyPI", Name: "django"},
				Ranges: []*osvschema.Range{
					{Events: []*osvschema.Event{{Fixed: "3.2.19"}}},
				},
			},
		},
	}
	pysec := &osvschema.Vulnerability{
		Id:      "PYSEC-2023-99",
		Summary: "Longer and more detailed summary for Django issue",
		Details: "Brief",
		Aliases: []string{"CVE-2023-1234", "GHSA-abcd-1234-efgh"},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": structpb.NewListValue(&structpb.ListValue{Values: []*structpb.Value{
					structpb.NewStringValue("CWE-89"),
					structpb.NewStringValue("CWE-79"),
				}}),
			},
		},
		Severity: []*osvschema.Severity{
			{Type: osvschema.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, // 9.8
		},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Ecosystem: "PyPI", Name: "django"},
				Ranges: []*osvschema.Range{
					{Events: []*osvschema.Event{{Fixed: "4.1.9"}}},
				},
			},
		},
	}
	identity := &file.PackageVersion{Ecosystem: "PyPI", Name: "django", Version: "3.2.0"}

	forward := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{ghsa, pysec}}, "3.2.0", identity)
	reversed := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{pysec, ghsa}}, "3.2.0", identity)

	assert.Len(t, forward, 1)
	assert.Equal(t, forward, reversed)

	v := forward[0]
	assert.Equal(t, "CVE-2023-1234", v.ID)
	assert.Equal(t, "9.8", v.CVSSScore)
	assert.Equal(t, "3.1", v.CVSSVersion)
	assert.Equal(t, "Longer and more detailed summary for Django issue", v.Summary)
	assert.Equal(t, "GHSA details text that is more descriptive", v.Details)
	assert.Equal(t, "https://github.com/advisories/GHSA-abcd-1234-efgh", v.AdvisoryURL)
	assert.Equal(t, []string{"GHSA-abcd-1234-efgh", "PYSEC-2023-99"}, v.Aliases)
	assert.Equal(t, []string{"CVE-2023-1234"}, v.CVEIDs)
	assert.Equal(t, []string{"CWE-79", "CWE-89"}, v.CWEIDs)
	assert.Equal(t, []string{"3.2.19", "4.1.9"}, v.FixVersions)
	assert.Equal(t, "3.2.19, 4.1.9", v.SuggestFixVersion)
	assert.Equal(t, "", v.OtherFixVersions)
}

func TestBuildVulns_MergeRepairEvidencePreservesUnknown(t *testing.T) {
	validSemver := &osvschema.Vulnerability{
		Id:      "GHSA-valid-1",
		Aliases: []string{"CVE-2024-0001"},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Ecosystem: "npm", Name: "demo"},
				Ranges: []*osvschema.Range{
					{
						Type:   osvschema.Range_SEMVER,
						Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "1.2.0"}},
					},
				},
			},
		},
	}
	validSecond := &osvschema.Vulnerability{
		Id:      "GHSA-valid-2",
		Aliases: []string{"CVE-2024-0001"},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Ecosystem: "npm", Name: "demo"},
				Ranges: []*osvschema.Range{
					{
						Type:   osvschema.Range_SEMVER,
						Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "1.3.0"}},
					},
				},
			},
		},
	}
	unverifiable := &osvschema.Vulnerability{
		Id:      "OSV-unverifiable-1",
		Aliases: []string{"CVE-2024-0001"},
		Affected: []*osvschema.Affected{
			{
				Package: &osvschema.Package{Ecosystem: "npm", Name: "demo"},
				Ranges: []*osvschema.Range{
					{
						Type:   osvschema.Range_GIT,
						Events: []*osvschema.Event{{Introduced: "0"}, {Fixed: "deadbeef"}},
					},
				},
			},
		},
	}
	identity := &file.PackageVersion{Ecosystem: "npm", Name: "demo", Version: "1.0.0"}

	forward := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{validSemver, unverifiable}}, "1.0.0", identity)
	reversed := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{unverifiable, validSemver}}, "1.0.0", identity)
	assert.Len(t, forward, 1)
	assert.Equal(t, forward, reversed)
	assert.Nil(t, forward[0].RepairEvidence)

	upgrade, covered := verifiedRepair("1.0.0", []FindingAssessment{{Finding: forward[0]}})
	assert.Empty(t, upgrade)
	assert.Nil(t, covered)

	validEvidence := &RepairEvidence{
		AdvisoryID: "GHSA-valid-1",
		Ecosystem:  "npm",
		Package:    "demo",
		Installed:  "1.0.0",
		Ranges:     []RepairInterval{{Start: "0", Fixed: "1.2.0"}},
	}
	assert.Nil(t, mergeRepairEvidence(validEvidence, nil))
	assert.Nil(t, mergeRepairEvidence(nil, validEvidence))

	bothValid := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{validSemver, validSecond}}, "1.0.0", identity)
	assert.Len(t, bothValid, 1)
	assert.NotNil(t, bothValid[0].RepairEvidence)
	assert.Len(t, bothValid[0].RepairEvidence.Ranges, 2)
}

func TestGroupCVSS(t *testing.T) {
	tests := []struct {
		name     string
		id       string
		groups   []models.GroupInfo
		expected string
	}{
		{
			name: "ID found in single group",
			id:   "CVE-2023-1234",
			groups: []models.GroupInfo{
				{
					IDs:         []string{"CVE-2023-1234"},
					MaxSeverity: "7.5",
				},
			},
			expected: "7.5",
		},
		{
			name: "first matching group with a score wins",
			id:   "CVE-2023-1234",
			groups: []models.GroupInfo{
				{
					IDs: []string{"CVE-2023-1234"},
				},
				{
					IDs:         []string{"CVE-2023-1234", "CVE-2023-9012"},
					MaxSeverity: "8.0",
				},
				{
					IDs:         []string{"CVE-2023-1234"},
					MaxSeverity: "4.5",
				},
			},
			expected: "8.0",
		},
		{
			name: "ID not found in any group",
			id:   "CVE-2023-9999",
			groups: []models.GroupInfo{
				{
					IDs:         []string{"CVE-2023-1234"},
					MaxSeverity: "7.5",
				},
				{
					IDs:         []string{"CVE-2023-5678"},
					MaxSeverity: "4.5",
				},
			},
			expected: "",
		},
		{
			name:     "Empty groups array",
			id:       "CVE-2023-1234",
			groups:   []models.GroupInfo{},
			expected: "",
		},
		{
			name: "Empty IDs array",
			id:   "CVE-2023-1234",
			groups: []models.GroupInfo{
				{
					IDs:         []string{},
					MaxSeverity: "7.5",
				},
			},
			expected: "",
		},
		{
			name: "Group with nil IDs",
			id:   "CVE-2023-1234",
			groups: []models.GroupInfo{
				{
					IDs:         nil,
					MaxSeverity: "7.5",
				},
			},
			expected: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rating := groupCVSSByID(models.PackageVulns{Groups: tt.groups})[tt.id]
			result, standard := rating.score, rating.version
			assert.Empty(t, standard)
			if result != tt.expected {
				t.Errorf("groupCVSS(%s, groups) = %s, want %s",
					tt.id, result, tt.expected)
			}
		})
	}
}

func TestGetSBOM(t *testing.T) {
	const workspaceID domain.ProjectID = 1

	cache := NewInMemoryCache()
	svc := NewService(nil, cache)

	// Setup test data
	cache.Set(workspaceID, "existing", FormattedSBOM{
		Components: []string{"comp1", "comp2"},
		Dependency: map[string][]string{
			"comp1": {"comp2"},
		},
		ComponentInfo: map[string]Component{
			"comp1": {Name: "comp1", Version: "1.0"},
		},
	})

	tests := []struct {
		name          string
		sbomName      string
		expectError   bool
		validateSBOM  bool
		expectedComps []string
	}{
		{
			name:          "existing SBOM",
			sbomName:      "existing",
			expectError:   false,
			validateSBOM:  true,
			expectedComps: []string{"comp1", "comp2"},
		},
		{
			name:         "non-existent SBOM",
			sbomName:     "nonexistent",
			expectError:  true,
			validateSBOM: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := svc.Get(workspaceID, tt.sbomName)

			if tt.expectError {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), "SBOM not found")
				assert.Equal(t, FormattedSBOM{}, result)
			} else {
				assert.NoError(t, err)

				if tt.validateSBOM {
					assert.Equal(t, tt.expectedComps, result.Components)
					assert.Contains(t, result.Dependency, "comp1")
					assert.Contains(t, result.ComponentInfo, "comp1")
					assert.Equal(t, "1.0", result.ComponentInfo["comp1"].Version)
				}
			}
		})
	}
}

func TestGetComponentToLevel(t *testing.T) {
	tests := []struct {
		name            string
		dependencyLevel map[int][]string
		expected        map[string]int
	}{
		{
			name:            "empty dependency map",
			dependencyLevel: map[int][]string{},
			expected:        map[string]int{},
		},
		{
			name: "single level",
			dependencyLevel: map[int][]string{
				1: {"comp1", "comp2", "comp3"},
			},
			expected: map[string]int{
				"comp1": 1,
				"comp2": 1,
				"comp3": 1,
			},
		},
		{
			name: "multiple levels",
			dependencyLevel: map[int][]string{
				1: {"comp1", "comp2"},
				2: {"comp3", "comp4"},
				3: {"comp5"},
			},
			expected: map[string]int{
				"comp1": 1,
				"comp2": 1,
				"comp3": 2,
				"comp4": 2,
				"comp5": 3,
			},
		},
		{
			name: "zero level components",
			dependencyLevel: map[int][]string{
				0: {"root1", "root2"},
				1: {"lib1", "lib2"},
				2: {"util1"},
			},
			expected: map[string]int{
				"root1": 0,
				"root2": 0,
				"lib1":  1,
				"lib2":  1,
				"util1": 2,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := getComponentToLevel(tt.dependencyLevel)

			// Check maps have same number of keys
			assert.Equal(t, len(tt.expected), len(result), "Maps have different sizes")

			// For each key, check if the level matches
			for comp, expectedLevel := range tt.expected {
				resultLevel, ok := result[comp]
				assert.True(t, ok, "Component %s not found in result", comp)
				assert.Equal(t, expectedLevel, resultLevel, "Component %s has level %d, want %d",
					comp, resultLevel, expectedLevel)
			}
		})
	}
}

func TestGetVulnComponents(t *testing.T) {
	tests := []struct {
		name          string
		componentInfo map[string]Component
		expected      []string
	}{
		{
			name: "no vulnerable components",
			componentInfo: map[string]Component{
				"comp1": {Name: "comp1", Version: "1.0", VulnNumber: 0},
				"comp2": {Name: "comp2", Version: "1.1", VulnNumber: 0},
			},
			expected: []string{},
		},
		{
			name: "some vulnerable components",
			componentInfo: map[string]Component{
				"comp1": {Name: "comp1", Version: "1.0", VulnNumber: 2},
				"comp2": {Name: "comp2", Version: "1.1", VulnNumber: 0},
				"comp3": {Name: "comp3", Version: "1.2", VulnNumber: 1},
			},
			expected: []string{"comp1", "comp3"},
		},
		{
			name: "all vulnerable components",
			componentInfo: map[string]Component{
				"comp1": {Name: "comp1", Version: "1.0", VulnNumber: 1},
				"comp2": {Name: "comp2", Version: "1.1", VulnNumber: 3},
			},
			expected: []string{"comp1", "comp2"},
		},
		{
			name:          "empty component info",
			componentInfo: map[string]Component{},
			expected:      []string{},
		},
		{
			name: "components with different vuln counts",
			componentInfo: map[string]Component{
				"comp1": {Name: "comp1", Version: "1.0", VulnNumber: 5},
				"comp2": {Name: "comp2", Version: "1.1", VulnNumber: 0},
				"comp3": {Name: "comp3", Version: "1.2", VulnNumber: 10},
			},
			expected: []string{"comp1", "comp3"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sbom := FormattedSBOM{
				ComponentInfo: tt.componentInfo,
			}

			result := sbom.GetVulnComponents()

			// Sort both slices for deterministic comparison
			sort.Strings(result)
			sort.Strings(tt.expected)

			assert.ElementsMatch(t, tt.expected, result,
				"GetVulnComponents() returned %v, want %v", result, tt.expected)
		})
	}
}

func TestDeleteSBOM(t *testing.T) {
	const workspaceID domain.ProjectID = 1

	setupCache := func() Cache {
		c := NewInMemoryCache()
		c.Set(workspaceID, "sbom1", FormattedSBOM{Components: []string{"comp1", "comp2"}})
		c.Set(workspaceID, "sbom2", FormattedSBOM{Components: []string{"comp3", "comp4"}})
		return c
	}

	tests := []struct {
		name          string
		sbomToDelete  string
		checkExisting string
		shouldExist   bool
	}{
		{
			name:          "delete existing SBOM",
			sbomToDelete:  "sbom1",
			checkExisting: "sbom1",
			shouldExist:   false,
		},
		{
			name:          "delete non-existent SBOM",
			sbomToDelete:  "nonexistent",
			checkExisting: "sbom2",
			shouldExist:   true, // other SBOMs should remain
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cache := setupCache()

			cache.Delete(workspaceID, tt.sbomToDelete)

			_, exists := cache.Get(workspaceID, tt.checkExisting)
			assert.Equal(t, tt.shouldExist, exists,
				"After deletion, SBOM '%s' existence = %v, want %v",
				tt.checkExisting, exists, tt.shouldExist)
		})
	}
}

func TestGetVulnDepPaths(t *testing.T) {
	tests := []struct {
		name      string
		startComp string
		endComps  []string
		depMap    map[string][]string
		expected  []VlunDepPath
	}{
		{
			name:      "empty dependency map",
			startComp: "A",
			endComps:  []string{"B"},
			depMap:    map[string][]string{},
			expected:  []VlunDepPath{},
		},
		{
			name:      "start component not in map",
			startComp: "nonexistent",
			endComps:  []string{"B"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {},
			},
			expected: []VlunDepPath{},
		},
		{
			name:      "start and end are same",
			startComp: "A",
			endComps:  []string{"A"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {},
			},
			expected: []VlunDepPath{},
		},
		{
			name:      "direct path",
			startComp: "A",
			endComps:  []string{"B"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {},
			},
			expected: []VlunDepPath{
				{
					Start: "A",
					End:   "B",
					Path:  []string{"A", "B"},
				},
			},
		},
		{
			name:      "multi-step path",
			startComp: "A",
			endComps:  []string{"D"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {"C"},
				"C": {"D"},
				"D": {},
			},
			expected: []VlunDepPath{
				{
					Start: "A",
					End:   "D",
					Path:  []string{"A", "B", "C", "D"},
				},
			},
		},
		{
			name:      "no path exists",
			startComp: "A",
			endComps:  []string{"X"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {"C"},
				"X": {"Y"},
				"Y": {},
			},
			expected: []VlunDepPath{},
		},
		{
			name:      "multiple end components",
			startComp: "A",
			endComps:  []string{"C", "D", "X"},
			depMap: map[string][]string{
				"A": {"B"},
				"B": {"C", "D"},
				"C": {},
				"D": {},
				"X": {},
			},
			expected: []VlunDepPath{
				{
					Start: "A",
					End:   "C",
					Path:  []string{"A", "B", "C"},
				},
				{
					Start: "A",
					End:   "D",
					Path:  []string{"A", "B", "D"},
				},
			},
		},
		{
			name:      "direct shortest path preferred over earlier indirect path",
			startComp: "express",
			endComps:  []string{"qs"},
			depMap: map[string][]string{
				"express":     {"body-parser", "qs"},
				"body-parser": {"qs"},
				"qs":          {},
			},
			expected: []VlunDepPath{
				{
					Start: "express",
					End:   "qs",
					Path:  []string{"express", "qs"},
				},
			},
		},
		{
			name:      "equal-length tie broken deterministically regardless of neighbor order",
			startComp: "app",
			endComps:  []string{"target"},
			depMap: map[string][]string{
				"app":    {"z-mid", "a-mid"},
				"z-mid":  {"target"},
				"a-mid":  {"target"},
				"target": {},
			},
			expected: []VlunDepPath{
				{
					Start: "app",
					End:   "target",
					Path:  []string{"app", "a-mid", "target"},
				},
			},
		},
		{
			name:      "shortest path with dependency cycle",
			startComp: "A",
			endComps:  []string{"D"},
			depMap: map[string][]string{
				"A": {"B", "C"},
				"B": {"A", "D"},
				"C": {"D"},
				"D": {"A"},
			},
			expected: []VlunDepPath{
				{
					Start: "A",
					End:   "D",
					Path:  []string{"A", "B", "D"},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetVulnDepPaths(tt.startComp, tt.endComps, tt.depMap)

			// Check result length
			assert.Equal(t, len(tt.expected), len(result),
				"Expected %d paths, got %d", len(tt.expected), len(result))

			// For tests expecting empty results
			if len(tt.expected) == 0 {
				assert.Empty(t, result)
				return
			}

			// Create a map for easier comparison by path end
			resultByEnd := make(map[string]VlunDepPath)
			for _, path := range result {
				resultByEnd[path.End] = path
			}

			// Check each path
			for _, expectedPath := range tt.expected {
				actualPath, found := resultByEnd[expectedPath.End]
				assert.True(t, found, "Expected path from %s to %s not found",
					expectedPath.Start, expectedPath.End)

				if found {
					// Verify path components
					assert.Equal(t, expectedPath.Start, actualPath.Start, "Start component mismatch")
					assert.Equal(t, expectedPath.End, actualPath.End, "End component mismatch")
					assert.Equal(t, len(expectedPath.Path), len(actualPath.Path), "Path length mismatch")

					// Verify path structure
					assert.Equal(t, expectedPath.Start, actualPath.Path[0], "Path should start with correct component")
					assert.Equal(t, expectedPath.End, actualPath.Path[len(actualPath.Path)-1], "Path should end with correct component")

					// For specific test cases we can validate the exact path
					if tt.name != "cyclic dependency" {
						assert.Equal(t, expectedPath.Path, actualPath.Path, "Path sequence mismatch")
					}
				}
			}
		})
	}
}
