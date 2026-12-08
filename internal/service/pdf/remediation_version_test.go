// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestPDFRemediationUsesAssessedInstalledVersion(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify PDF version text")
	}
	const cve = "CVE-2025-99999"
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"fixture": {Name: "fixture", Version: "NOASSERTION", InstalledVersion: pdfConfirmedVersion("fixture", "2.0.0"),
			Vulns: []ssbom.Vuln{{ID: cve, CVEIDs: []string{cve}, CVSSScore: "8.0", KEV: ssbom.KEVUnlisted,
				RepairEvidence: &ssbom.RepairEvidence{AdvisoryID: cve, Ecosystem: "npm", Package: "fixture", Installed: "2.0.0",
					Ranges: []ssbom.RepairInterval{{Start: "0", Fixed: "2.0.1"}}}}}},
		"legacy": {Name: "legacy", Version: "1.5", Vulns: []ssbom.Vuln{{ID: "TEST-2", CVSSScore: "2.0"}}},
	}}
	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			var output bytes.Buffer
			require.NoError(t, Generate(&output, Report{Language: lang, SBOM: bom}))
			cmd := exec.Command(extract, "-layout", "-", "-")
			cmd.Stdin = &output
			raw, err := cmd.Output()
			require.NoError(t, err)
			home, continuation, found := strings.Cut(string(raw), "\f")
			require.True(t, found)
			require.NotContains(t, home, "fixture 2.0.0")
			require.Contains(t, continuation, "2.0.0 → 2.0.1")
			doc := &document{language: lang}
			_, details, found := strings.Cut(continuation, doc.label("Remediation details", "修補交辦明細"))
			require.True(t, found)
			firstTask, _, _ := strings.Cut(details, "\n2. ")
			require.Contains(t, firstTask, doc.label("Next action | Test the upgrade to 2.0.1", "下一步 | 測試升級至 2.0.1"))
			ranking := strings.Join(strings.Fields(continuation), " ")
			require.Contains(t, ranking, "1 fixture 2.0.0 2.0.1")
			require.Contains(t, ranking, "2 legacy 1.5")
		})
	}
}
