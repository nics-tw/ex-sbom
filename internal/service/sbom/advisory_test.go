// SPDX-License-Identifier: MIT

//go:build unit

package ssbom

import (
	"encoding/json"
	"testing"
	"time"

	"ex-sbom/internal/domain"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestBuildVulnsKeepsAdvisorySource(t *testing.T) {
	v := &osvschema.Vulnerability{Id: "GHSA-aaaa", Aliases: []string{"CVE-2025-0001", "RHSA-aaaa", "RHSA-aaaa"}, Published: timestamppb.New(time.Date(2025, 3, 2, 0, 0, 0, 0, time.UTC)), References: []*osvschema.Reference{
		{Type: osvschema.Reference_WEB, Url: "https://example.org/unrelated"},
		{Type: osvschema.Reference_ADVISORY, Url: "data:text/html,broken"},
		{Type: osvschema.Reference_ADVISORY, Url: "https://example.org/first"},
		{Type: osvschema.Reference_ADVISORY, Url: "https://example.org/second"}}}
	got := buildVulns(models.PackageVulns{Vulnerabilities: []*osvschema.Vulnerability{v}}, "1", nil)[0]
	require.Equal(t, []string{"GHSA-aaaa", "RHSA-aaaa"}, got.Aliases)
	require.Equal(t, "2025-03-02T00:00:00Z", got.Published)
	require.Equal(t, "https://example.org/first", got.AdvisoryURL)
}

func TestAdvisoryMetadataSnapshotCompatibility(t *testing.T) {
	var old Vuln
	require.NoError(t, json.Unmarshal([]byte(`{"id":"CVE-2025-0001","summary":"original"}`), &old))
	b, err := json.Marshal(old)
	require.NoError(t, err)
	for _, k := range []string{"aliases", "published", "advisory_url"} {
		require.NotContains(t, string(b), k)
	}
	fresh := old
	fresh.AdvisoryURL = "https://example.org/advisory"
	bom := func(v Vuln) FormattedSBOM {
		return FormattedSBOM{ComponentInfo: map[string]Component{"p": {Name: "p", Version: "1", Vulns: []Vuln{v}}}, ComponentToLevel: map[string]int{"p": 0}}
	}
	a, z := bom(old), bom(fresh)
	require.NotEqual(t, HashSBOM(a), HashSBOM(z))
	require.True(t, sameVulnRisks([]Vuln{old}, []Vuln{fresh}, nil, nil))
	repo := &checksumTrackingRepo{byChecksum: map[string]domain.Version{HashSBOM(a): "old"}}
	svc := NewService(repo, NewInMemoryCache())
	require.Error(t, svc.SaveParsed(wsID, "wrong-token", z, HashSBOM(a), time.Time{}))
	require.NoError(t, svc.SaveParsed(wsID, "new", z, HashSBOM(z), time.Time{}))
	v, err := svc.FindVersionForSBOM(wsID, HashSBOM(z), z)
	require.NoError(t, err)
	require.Equal(t, domain.Version("new"), v)
}
