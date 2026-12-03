//go:build unit

// SPDX-License-Identifier: MIT
package pdf

import (
	"testing"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestRankingBasisAttributesEachProbabilityToItsCVE(t *testing.T) {
	const listed, forecast, historical = "CVE-2025-1001", "CVE-2025-1002", "CVE-2025-1003"
	v := ssbom.Vuln{
		ID: listed, CVEIDs: []string{listed, forecast, historical},
		KEV: ssbom.KEVListed, KEVCVEs: []string{listed},
		EPSS: "0.42", EPSSCVE: forecast, LEV: "0.12", LEVCVE: historical,
		LEVMethod: first.LEVMethod, LEVPartial: true,
	}
	for _, kev := range []ssbom.KEVStatus{ssbom.KEVListed, ssbom.KEVUnlisted} {
		v.KEV = kev
		if kev == ssbom.KEVUnlisted {
			v.KEVCVEs = nil
		}
		driver := ssbom.FindingAssessment{Finding: v, Signal: v.ExploitationSignal(kev, nil)}
		for _, lang := range []string{English, TraditionalChinese} {
			d := &document{language: lang}
			for _, homepage := range []bool{true, false} {
				got := d.rankingBasis(driver, nil, homepage)
				require.Contains(t, got, "EPSS 42% ("+forecast+")")
				require.Contains(t, got, d.label("LEV at least 12%", "LEV 至少 12%")+" ("+historical+")")
			}
		}
	}
}
