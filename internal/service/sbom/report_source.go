// SPDX-License-Identifier: MIT

package ssbom

import (
	"strings"
	"time"

	"ex-sbom/util/file"

	"github.com/google/osv-scalibr/purl"
)

type QueryStatus string

const (
	QueryCompleted QueryStatus = "completed"
	QueryPartial   QueryStatus = "partial"
	QueryNotRun    QueryStatus = "not_run"
	QueryFailed    QueryStatus = "failed"
)

const (
	QueryReasonMissingPURL          = "missing_purl"
	QueryReasonInvalidPURL          = "invalid_purl"
	QueryReasonUnsupportedEcosystem = "unsupported_ecosystem"
	QueryReasonMissingVersion       = "missing_version"
	QueryReasonNotQueried           = "not_queried"
)

func classifyComponentQuery(locator, version string, pkg file.PackageVersion, observation file.QueryObservation, hasFindings bool) (QueryStatus, string) {
	if pkg.Name != "" {
		if _, confirmed := observation.Packages[pkg]; hasFindings || confirmed {
			return QueryCompleted, ""
		}
	}
	if strings.TrimSpace(locator) == "" {
		return QueryNotRun, QueryReasonMissingPURL
	}
	p, err := purl.FromString(locator)
	if err != nil {
		return QueryNotRun, QueryReasonInvalidPURL
	}
	if strings.TrimSpace(version) == "" && strings.TrimSpace(p.Version) == "" {
		return QueryNotRun, QueryReasonMissingVersion
	}
	if file.EcosystemFromPURL(p) == "" || pkg.Name == "" {
		return QueryNotRun, QueryReasonUnsupportedEcosystem
	}
	return QueryNotRun, QueryReasonNotQueried
}

// ReportSource is server-observed provenance. It is saved with the
// snapshot and signed in the preview, independently of the result hash.
type ReportSource struct {
	FileName               string          `json:"filename,omitempty"`
	FileSHA256             string          `json:"sha256,omitempty"`
	Specification          string          `json:"specification,omitempty"`
	EffectiveSpecification string          `json:"effective_specification,omitempty"`
	SpecDowngraded         bool            `json:"spec_downgraded,omitempty"`
	HasDependencyInfo      *bool           `json:"has_dependency_info,omitempty"`
	Status                 QueryStatus     `json:"query_status,omitempty"`
	QueriedAt              *time.Time      `json:"queried_at,omitempty"`
	KEVCatalogVersion      string          `json:"kev_catalog_version,omitempty"`
	KEVCheckedAt           *time.Time      `json:"kev_checked_at,omitempty"`
	LEVArchiveStatus       string          `json:"lev_archive_status,omitempty"`
	GoComponents           map[string]bool `json:"go_components,omitempty"`
}

const (
	LEVArchiveDisabled   = "disabled"
	LEVArchiveConfigured = "configured"
	LEVRecentEPSS        = "recent_epss"
)

func (source *ReportSource) LEVDisabled() bool {
	return source != nil && source.LEVArchiveStatus == LEVArchiveDisabled
}

func storedVulnCount(components map[string]Component) int {
	var stored int
	for _, component := range components {
		stored += len(component.Vulns)
	}
	return stored
}

func observedSource(packages []file.PackageVersion, components map[string]Component, observation file.QueryObservation) *ReportSource {
	return observedSourceWithRawCount(packages, components, observation, storedVulnCount(components))
}

func observedSourceWithRawCount(packages []file.PackageVersion, components map[string]Component, observation file.QueryObservation, rawFindings int) *ReportSource {
	source := &ReportSource{Status: QueryNotRun}
	if observation.CompletedAt.IsZero() {
		return source
	}

	source.Status = QueryCompleted
	source.QueriedAt = &observation.CompletedAt
	if len(packages) == 0 || len(packages) != len(components) {
		source.Status = QueryPartial
		return source
	}
	for _, pkg := range packages {
		if _, confirmed := observation.Packages[pkg]; !confirmed {
			source.Status = QueryPartial
			break
		}
	}
	// The persisted inventory is keyed by display name and can omit findings
	// the scanner observed. Compare against pre-dedup raw findings so CVE
	// deduplication does not falsely demote completed queries to partial.
	if observation.MinimumFindings > 0 {
		if max(rawFindings, storedVulnCount(components)) < observation.MinimumFindings {
			source.Status = QueryPartial
		}
	}
	return source
}
