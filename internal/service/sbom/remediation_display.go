// SPDX-License-Identifier: MIT

package ssbom

import "ex-sbom/client/first"

// RemediationDisplay is derived for the web from the same ranking used by the PDF.
type RemediationDisplay struct {
	DisplayName        string   `json:"display_name"`
	Indirect           bool     `json:"indirect"`
	Priority           string   `json:"priority"`
	DriverID           string   `json:"driver_id"`
	Upgrade            string   `json:"upgrade"`
	InstalledVersion   string   `json:"installed_version"`
	InstalledConfirmed bool     `json:"installed_confirmed"`
	KEVStatus          string   `json:"kev_status"`
	KEVIDs             []string `json:"kev_ids"`
	ResidualKEV        []string `json:"residual_kev"`
	DriverKEVStatus    string   `json:"driver_kev_status"`
	DriverKEVIDs       []string `json:"driver_kev_ids"`
	Covered            int      `json:"covered"`
	Total              int      `json:"total"`
	CVSS               *float64 `json:"cvss,omitempty"`
	EPSS               *float64 `json:"epss,omitempty"`
	EPSSPartial        bool     `json:"epss_partial"`
	EPSSCVE            string   `json:"epss_cve,omitempty"`
	LEV                *float64 `json:"lev,omitempty"`
	LEVPartial         bool     `json:"lev_partial"`
	LEVDisabled        bool     `json:"lev_disabled"`
	LEVCVE             string   `json:"lev_cve,omitempty"`
	Likelihood         *float64 `json:"likelihood,omitempty"`
	LikelihoodComplete bool     `json:"likelihood_complete"`
	Malicious          bool     `json:"malicious,omitempty"`
}

var displayPriorities = [...]string{
	RemediationRoutine:   "routine",
	RemediationReview:    "review",
	RemediationAttention: "attention",
	RemediationElevated:  "elevated",
	RemediationUrgent:    "urgent",
}

func displayKEV(status KEVStatus) string {
	if status == KEVListed || status == KEVUnlisted {
		return string(status)
	}
	return "unknown"
}

// RemediationByComponent uses the original component key even when names and versions repeat.
func (bom FormattedSBOM) RemediationByComponent() map[string]RemediationDisplay {
	threshold := RemediationThreshold
	result := make(map[string]RemediationDisplay)
	for _, assessment := range bom.RemediationAssessments(&threshold) {
		component := bom.ComponentInfo[assessment.Key]
		driver := assessment.Driver
		finding := driver.Finding
		driverKEV, driverIDs := finding.KEVEvidence()
		installed := component.ConfirmedInstalledVersion()
		status := KEVUnlisted
		if len(assessment.KEVCVEs) > 0 {
			status = KEVListed
		} else {
			for _, v := range component.Vulns {
				if kev, _ := v.KEVEvidence(); kev != KEVUnlisted {
					status = KEVUnknown
					break
				}
			}
		}
		malicious := driver.Malicious
		if !malicious {
			for _, v := range component.Vulns {
				if IsMaliciousPackage(v) {
					malicious = true
					break
				}
			}
		}
		display := RemediationDisplay{
			DisplayName: assessment.Name, Indirect: bom.ComponentToLevel[assessment.Key] > 0,
			Priority: displayPriorities[driver.Priority],
			DriverID: finding.ID, Upgrade: assessment.Upgrade,
			InstalledVersion: installed, InstalledConfirmed: installed != "",
			KEVStatus: displayKEV(status), KEVIDs: append([]string{}, assessment.KEVCVEs...),
			ResidualKEV:     append([]string{}, assessment.ResidualUrgentCVEs...),
			DriverKEVStatus: displayKEV(driverKEV), DriverKEVIDs: append([]string{}, driverIDs...),
			Covered: assessment.Covered, Total: len(component.Vulns),
			LikelihoodComplete: driver.Signal.Complete, LEVDisabled: bom.ReportSource.LEVDisabled(),
			Malicious: malicious,
		}
		if driver.HasCVSS {
			value := driver.CVSS
			display.CVSS = &value
		}
		if value, ok := first.ParseProbability(finding.EPSS); ok {
			display.EPSS, display.EPSSPartial, display.EPSSCVE = &value, finding.EPSSPartial, finding.EPSSCVE
		}
		if value, ok := finding.VerifiedLEV(); ok && !display.LEVDisabled {
			display.LEV, display.LEVPartial, display.LEVCVE = &value, finding.LEVPartial, finding.LEVCVE
		}
		if driver.Signal.Available {
			value := driver.Signal.Value
			display.Likelihood = &value
		}
		result[assessment.Key] = display
	}
	return result
}
