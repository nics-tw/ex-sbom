// Copyright (c) 2025 國家資通安全研究院-前瞻研究籌獲中心 National Institute of Cyber Security(RA)
// SPDX-License-Identifier: MIT
// Licensed under the MIT License. See LICENSE file in the project root for license information.

//go:build unit

package topology

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"ex-sbom/internal/handler/middleware"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func init() { gin.SetMode(gin.TestMode) }

const (
	testProjectID int64 = 1
	testSBOMName        = "empty"
)

// newTopologyTest builds a Handler backed by a real in-memory cache and stores
// an SBOM with no dependency levels/relations, so svc.Get returns it without a
// database. It returns a ready-to-serve gin context and its recorder.
func newTopologyTest(t *testing.T) (*Handler, *gin.Context, *httptest.ResponseRecorder) {
	t.Helper()

	cache := ssbom.NewInMemoryCache()
	cache.Set(testProjectID, testSBOMName, ssbom.FormattedSBOM{
		Components:        []string{},
		DependencyLevel:   map[int][]string{},
		Dependency:        map[string][]string{},
		ReverseDependency: map[string][]string{},
		ComponentToLevel:  map[string]int{},
		ComponentInfo:     map[string]ssbom.Component{},
	})

	h := New(ssbom.NewService(nil, cache))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(middleware.ProjectIDKey, testProjectID)
	c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)

	return h, c, w
}

// TestListComponents_NoDependencyLevel verifies that an SBOM without any
// dependency levels yields an empty JSON array ([]) for data, not null, so the
// frontend's array handling does not fall into an error path.
func TestListComponents_NoDependencyLevel(t *testing.T) {
	h, c, w := newTopologyTest(t)

	h.ListComponents(c)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"data":[]`)
	assert.NotContains(t, w.Body.String(), `"data":null`)

	var resp struct {
		Data []map[string]any `json:"data"`
	}
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
	assert.NotNil(t, resp.Data)
	assert.Empty(t, resp.Data)
}

// TestGetRelations_NoDependency verifies the relations endpoint also returns []
// rather than null when there are no dependencies.
func TestGetRelations_NoDependency(t *testing.T) {
	h, c, w := newTopologyTest(t)

	h.GetRelations(c)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"data":[]`)
	assert.NotContains(t, w.Body.String(), `"data":null`)
}

// TestGetComponentVulnDep_NoPaths verifies the vuln-dep endpoint always returns
// data as [] (never omitting the key or sending null) when a valid component
// has no vulnerability dependency paths, keeping the API contract consistent.
func TestGetComponentVulnDep_NoPaths(t *testing.T) {
	const comp = "libA"

	cache := ssbom.NewInMemoryCache()
	cache.Set(testProjectID, testSBOMName, ssbom.FormattedSBOM{
		Components:        []string{comp},
		DependencyLevel:   map[int][]string{0: {comp}},
		Dependency:        map[string][]string{},
		ReverseDependency: map[string][]string{},
		ComponentToLevel:  map[string]int{comp: 0},
		ComponentInfo:     map[string]ssbom.Component{comp: {Name: comp}},
	})
	h := New(ssbom.NewService(nil, cache))

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Set(middleware.ProjectIDKey, testProjectID)
	c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
	c.Request = httptest.NewRequest(http.MethodGet, "/?component="+comp, nil)

	h.GetComponentVulnDep(c)

	require.Equal(t, http.StatusOK, w.Code)
	assert.Contains(t, w.Body.String(), `"data":[]`)
	assert.NotContains(t, w.Body.String(), `"data":null`)
}

func TestGetComponentExposesSharedAssessmentAndKeepsCandidates(t *testing.T) {
	h, c, recorder := newTopologyTest(t)
	const key = "internal-key"
	finding := ssbom.Vuln{ID: "legacy-advisory", CVSSScore: "8.5", FixVersions: []string{"1.1.0"}, SuggestFixVersion: "1.1.0"}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		key: {Name: "display-name", Version: "1.0.0", Vulns: []ssbom.Vuln{finding}},
	}}
	cache := ssbom.NewInMemoryCache()
	cache.Set(testProjectID, testSBOMName, bom)
	h.svc = ssbom.NewService(nil, cache)
	c.Request = httptest.NewRequest(http.MethodGet, "/?component="+key, nil)
	h.GetComponent(c)
	require.Equal(t, http.StatusOK, recorder.Code)
	var response struct {
		Data struct {
			Remediation ssbom.RemediationDisplay `json:"remediation"`
			Vulns       []ssbom.Vuln             `json:"vulns"`
			Candidate   string                   `json:"suggested_fix_version"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(recorder.Body.Bytes(), &response))
	require.Equal(t, bom.RemediationByComponent()[key], response.Data.Remediation)
	require.Equal(t, "1.1.0", response.Data.Candidate)
	require.Equal(t, "1.1.0", response.Data.Vulns[0].SuggestFixVersion)
	require.Empty(t, response.Data.Remediation.Upgrade)
}

func TestTopologyListAndRelationsDeterministicOrder(t *testing.T) {
	cache := ssbom.NewInMemoryCache()
	cache.Set(testProjectID, testSBOMName, ssbom.FormattedSBOM{
		Components: []string{"a", "b", "c", "d"},
		DependencyLevel: map[int][]string{
			2: {"d"},
			0: {"a", "b"},
			1: {"c"},
		},
		Dependency: map[string][]string{
			"b": {"c"},
			"a": {"c"},
			"c": {"d"},
		},
		ComponentToLevel: map[string]int{
			"a": 0, "b": 0, "c": 1, "d": 2,
		},
		ComponentInfo: map[string]ssbom.Component{
			"a": {Name: "a"}, "b": {Name: "b"}, "c": {Name: "c"}, "d": {Name: "d"},
		},
	})
	h := New(ssbom.NewService(nil, cache))

	fetchLevels := func() []int {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(middleware.ProjectIDKey, testProjectID)
		c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		h.ListComponents(c)
		require.Equal(t, http.StatusOK, w.Code)
		var resp struct {
			Data []struct {
				Level int `json:"level"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		out := make([]int, len(resp.Data))
		for i, item := range resp.Data {
			out[i] = item.Level
		}
		return out
	}

	fetchRelations := func() []string {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(middleware.ProjectIDKey, testProjectID)
		c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		h.GetRelations(c)
		require.Equal(t, http.StatusOK, w.Code)
		var resp struct {
			Data []struct {
				Root string `json:"root_component"`
				Sub  string `json:"sub_component"`
			} `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		out := make([]string, len(resp.Data))
		for i, item := range resp.Data {
			out[i] = item.Root + "->" + item.Sub
		}
		return out
	}

	for i := 0; i < 25; i++ {
		assert.Equal(t, []int{0, 1, 2}, fetchLevels())
		assert.Equal(t, []string{"a->c", "b->c", "c->d"}, fetchRelations())
	}
}

func TestListComponents_FiltersByKEVAndSeverity(t *testing.T) {
	cache := ssbom.NewInMemoryCache()
	cache.Set(testProjectID, testSBOMName, ssbom.FormattedSBOM{
		Components: []string{"kev-crit", "high-only", "low-only"},
		DependencyLevel: map[int][]string{
			0: {"kev-crit", "high-only"},
			1: {"low-only"},
		},
		ComponentInfo: map[string]ssbom.Component{
			"kev-crit": {
				Name: "kev-crit", VulnNumber: 1,
				Vulns: []ssbom.Vuln{{ID: "CVE-2021-44228", CVEIDs: []string{"CVE-2021-44228"}, CVSSScore: "10.0", KEV: ssbom.KEVListed, KEVCVEs: []string{"CVE-2021-44228"}}},
			},
			"high-only": {
				Name: "high-only", VulnNumber: 1,
				Vulns: []ssbom.Vuln{{ID: "CVE-2023-1", CVSSScore: "7.5", KEV: ssbom.KEVUnlisted}},
			},
			"low-only": {
				Name: "low-only", VulnNumber: 1,
				Vulns: []ssbom.Vuln{{ID: "CVE-2023-2", CVSSScore: "2.0", KEV: ssbom.KEVUnlisted}},
			},
		},
	})
	h := New(ssbom.NewService(nil, cache))

	call := func(query string) (int, []map[string]any) {
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(middleware.ProjectIDKey, testProjectID)
		c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
		c.Request = httptest.NewRequest(http.MethodGet, "/?"+query, nil)
		h.ListComponents(c)
		var resp struct {
			Data []map[string]any `json:"data"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &resp)
		return w.Code, resp.Data
	}

	code, data := call("kev=true")
	require.Equal(t, http.StatusOK, code)
	require.Len(t, data, 1)
	assert.Equal(t, []any{"kev-crit"}, data[0]["components"])

	code, data = call("severity=high,low")
	require.Equal(t, http.StatusOK, code)
	require.Len(t, data, 2)
	assert.Equal(t, []any{"high-only"}, data[0]["components"])
	assert.Equal(t, []any{"low-only"}, data[1]["components"])

	code, _ = call("severity=bogus")
	require.Equal(t, http.StatusBadRequest, code)
}

func TestListComponents_ExposesUnqueriedComponents(t *testing.T) {
	run := func(bom ssbom.FormattedSBOM) (map[string]any, string) {
		cache := ssbom.NewInMemoryCache()
		cache.Set(testProjectID, testSBOMName, bom)
		h := New(ssbom.NewService(nil, cache))
		w := httptest.NewRecorder()
		c, _ := gin.CreateTestContext(w)
		c.Set(middleware.ProjectIDKey, testProjectID)
		c.Params = gin.Params{{Key: "name", Value: testSBOMName}}
		c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
		h.ListComponents(c)
		require.Equal(t, http.StatusOK, w.Code)
		var resp struct {
			Data []map[string]any `json:"data"`
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &resp))
		require.Len(t, resp.Data, 1)
		return resp.Data[0], w.Body.String()
	}

	t.Run("partial scan exposes not_run and failed components in order", func(t *testing.T) {
		level, _ := run(ssbom.FormattedSBOM{
			Components:      []string{"a-done", "b-missing-purl", "c-failed"},
			DependencyLevel: map[int][]string{0: {"a-done", "b-missing-purl", "c-failed"}},
			ComponentInfo: map[string]ssbom.Component{
				"a-done":         {Name: "a-done", QueryStatus: ssbom.QueryCompleted},
				"b-missing-purl": {Name: "b-missing-purl", QueryStatus: ssbom.QueryNotRun, QueryReason: ssbom.QueryReasonMissingPURL},
				"c-failed":       {Name: "c-failed", QueryStatus: ssbom.QueryFailed},
			},
			ReportSource: &ssbom.ReportSource{Status: ssbom.QueryPartial},
		})
		assert.Equal(t, []any{"b-missing-purl", "c-failed"}, level["components_unqueried"])
	})

	t.Run("whole-report not_run marks every listed component unqueried", func(t *testing.T) {
		level, _ := run(ssbom.FormattedSBOM{
			Components:      []string{"pkg-a", "pkg-b"},
			DependencyLevel: map[int][]string{0: {"pkg-a", "pkg-b"}},
			ComponentInfo: map[string]ssbom.Component{
				"pkg-a": {Name: "pkg-a"},
				"pkg-b": {Name: "pkg-b", QueryStatus: ssbom.QueryNotRun},
			},
			ReportSource: &ssbom.ReportSource{Status: ssbom.QueryNotRun},
		})
		assert.Equal(t, []any{"pkg-a", "pkg-b"}, level["components_unqueried"])
	})

	t.Run("legacy snapshot without query status omits components_unqueried", func(t *testing.T) {
		level, body := run(ssbom.FormattedSBOM{
			Components:      []string{"legacy"},
			DependencyLevel: map[int][]string{0: {"legacy"}},
			ComponentInfo: map[string]ssbom.Component{
				"legacy": {Name: "legacy"},
			},
		})
		_, hasField := level["components_unqueried"]
		assert.False(t, hasField)
		assert.NotContains(t, body, "components_unqueried")
	})
}
