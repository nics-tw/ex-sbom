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

func TestOversizedRankedRowRepeatsRankOnContinuation(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to inspect report pages")
	}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"long": {Name: strings.Repeat("long-component-", 100), Version: "1", Vulns: []ssbom.Vuln{{ID: "TEST-ROW", CVSSScore: "7.5"}}},
	}}
	for _, lang := range []string{English, TraditionalChinese} {
		t.Run(lang, func(t *testing.T) {
			var pdf bytes.Buffer
			require.NoError(t, Generate(&pdf, Report{Language: lang, SBOM: bom}))
			cmd := exec.Command(extract, "-layout", "-", "-")
			cmd.Stdin = &pdf
			raw, err := cmd.Output()
			require.NoError(t, err)
			d := &document{language: lang}
			marker := d.label("Order 1 (continued)", "順位 1（續）")
			for _, page := range strings.Split(string(raw), "\f") {
				if strings.Contains(page, marker) {
					require.Contains(t, page, d.label("Remediation order", "修補順序表"))
					return
				}
			}
			t.Fatalf("missing rank on continuation page: %s", marker)
		})
	}
}
