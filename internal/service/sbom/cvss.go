// SPDX-License-Identifier: MIT

package ssbom

import (
	"math"
	"strconv"
	"strings"

	"ex-sbom/util/file"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/ossf/osv-schema/bindings/go/osvschema"
	cvss20 "github.com/pandatix/go-cvss/20"
	cvss30 "github.com/pandatix/go-cvss/30"
	cvss31 "github.com/pandatix/go-cvss/31"
	cvss40 "github.com/pandatix/go-cvss/40"
)

type cvssRating struct {
	score   string
	version string
}

func groupCVSSByID(pkg models.PackageVulns) map[string]cvssRating {
	fallbacks := make(map[string]cvssRating)
	if len(pkg.Groups) == 0 {
		return fallbacks
	}
	standards := make(map[[2]string]string)
	for _, advisory := range pkg.Vulnerabilities {
		score, standard := advisoryCVSS(advisory, nil)
		if standard != "" {
			key := [2]string{advisory.GetId(), score}
			standards[key] = max(standards[key], standard)
		}
	}
	for _, group := range pkg.Groups {
		if group.MaxSeverity == "" {
			continue
		}
		rating := cvssRating{score: group.MaxSeverity}
		for _, id := range group.IDs {
			rating.version = max(rating.version, standards[[2]string{id, rating.score}])
		}
		for _, id := range group.IDs {
			if _, alreadyScored := fallbacks[id]; !alreadyScored {
				fallbacks[id] = rating
			}
		}
	}
	return fallbacks
}

func advisoryCVSS(v *osvschema.Vulnerability, identity *file.PackageVersion) (string, string) {
	best := -1.0
	var version string
	consider := func(severities []*osvschema.Severity) {
		for _, severity := range severities {
			score, standard := vectorScore(severity)
			if standard != "" && (score > best || (score == best && standard > version)) {
				best, version = score, standard
			}
		}
	}
	consider(v.GetSeverity())
	if version == "" && identity != nil && identity.Name != "" {
		ecosystem, err := osvecosystem.Parse(identity.Ecosystem)
		if err == nil && !ecosystem.IsEmpty() {
			for _, affected := range v.GetAffected() {
				pkg := affected.GetPackage()
				if pkg.GetName() != identity.Name {
					continue
				}
				affectedEcosystem, err := osvecosystem.Parse(pkg.GetEcosystem())
				if err == nil && ecosystem.Equal(affectedEcosystem) {
					consider(affected.GetSeverity())
				}
			}
		}
	}
	if version == "" {
		return "", ""
	}
	return strconv.FormatFloat(best, 'f', 1, 64), version
}

func vectorScore(severity *osvschema.Severity) (float64, string) {
	value := severity.GetScore()
	switch severity.GetType() {
	case osvschema.Severity_CVSS_V2:
		if v, err := cvss20.ParseVector(value); err == nil {
			return v.BaseScore(), "2.0"
		}
	case osvschema.Severity_CVSS_V3:
		if strings.HasPrefix(value, "CVSS:3.0/") {
			if v, err := cvss30.ParseVector(value); err == nil {
				return v.BaseScore(), "3.0"
			}
		}
		if strings.HasPrefix(value, "CVSS:3.1/") {
			if v, err := cvss31.ParseVector(value); err == nil {
				return v.BaseScore(), "3.1"
			}
		}
	case osvschema.Severity_CVSS_V4:
		if v, err := cvss40.ParseVector(value); err == nil {
			return v.Score(), "4.0"
		}
	}
	return 0, ""
}

// SeverityCounts counts vulnerabilities grouped by CVSS severity bucket.
type SeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	None     int `json:"none"`
	Unknown  int `json:"unknown"`
}

// ClassifyCVSSSeverity maps a CVSS score string into 0..5 severity levels
// (0=unknown, 1=none, 2=low, 3=medium, 4=high, 5=critical), matching PDF reports.
func ClassifyCVSSSeverity(value string) int {
	score, err := strconv.ParseFloat(value, 64)
	switch {
	case err != nil || math.IsNaN(score) || score < 0 || score > 10:
		return 0
	case score >= 9:
		return 5
	case score >= 7:
		return 4
	case score >= 4:
		return 3
	case score > 0:
		return 2
	default:
		return 1
	}
}

// CountBySeverity aggregates vulnerability severity counts across all components.
func CountBySeverity(bom FormattedSBOM) SeverityCounts {
	var counts SeverityCounts
	for _, component := range bom.ComponentInfo {
		for _, v := range component.Vulns {
			switch ClassifyCVSSSeverity(v.CVSSScore) {
			case 5:
				counts.Critical++
			case 4:
				counts.High++
			case 3:
				counts.Medium++
			case 2:
				counts.Low++
			case 1:
				counts.None++
			default:
				counts.Unknown++
			}
		}
	}
	return counts
}

// DiffSeverityCounts returns b - a for each severity bucket.
func DiffSeverityCounts(a, b SeverityCounts) SeverityCounts {
	return SeverityCounts{
		Critical: b.Critical - a.Critical,
		High:     b.High - a.High,
		Medium:   b.Medium - a.Medium,
		Low:      b.Low - a.Low,
		None:     b.None - a.None,
		Unknown:  b.Unknown - a.Unknown,
	}
}
