// SPDX-License-Identifier: MIT
//go:build unit

package pdf

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"

	"ex-sbom/client/first"
	ssbom "ex-sbom/internal/service/sbom"

	"github.com/stretchr/testify/require"
)

func TestLEVThresholdsDistinguishConfirmedAndIndeterminate(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext required to verify PDF threshold counts")
	}
	bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
		"sample": {Name: "sample", Vulns: []ssbom.Vuln{
			{ID: "A", LEV: "0.08", LEVMethod: first.RecentLEVMethod, LEVPartial: true},
			{ID: "B", LEV: "0.10", LEVMethod: first.LEVMethod, LEVPartial: true},
			{ID: "C", LEV: "0.50", LEVMethod: first.RecentLEVMethod, LEVPartial: true},
			{ID: "D", LEV: "0.90", LEVMethod: first.LEVMethod},
			{ID: "E", LEV: "0.05", LEVMethod: first.LEVMethod},
			{ID: "F"},
			{ID: "G", LEV: "0.80", LEVPartial: true},
		}},
	}}
	for _, lang := range []string{TraditionalChinese, English} {
		for _, status := range []string{ssbom.LEVArchiveConfigured, ssbom.LEVArchiveDisabled} {
			t.Run(lang+"/"+status, func(t *testing.T) {
				bom.ReportSource = &ssbom.ReportSource{LEVArchiveStatus: status}
				var output bytes.Buffer
				require.NoError(t, Generate(&output, Report{Language: lang, SBOM: bom}))
				cmd := exec.Command(extract, "-layout", "-", "-")
				cmd.Stdin = &output
				data, err := cmd.Output()
				require.NoError(t, err)
				text := strings.Join(strings.Fields(string(data)), " ")
				d := document{language: lang}
				confirmed := d.label("Confirmed at or above", "確認達標")
				indeterminate := d.label("Inconclusive lower bound", "僅憑下限無法判定")
				unavailable := d.label("LEV unavailable or unverified", "LEV 未取得或未驗證")
				note := d.label("LEV derived from the last 30 days", "近期 LEV 僅依最近 30 天")
				if status == ssbom.LEVArchiveDisabled {
					require.Contains(t, text, d.label("Disabled at scan time", "掃描時未啟用"))
					for _, label := range []string{confirmed, indeterminate, unavailable, note} {
						require.NotContains(t, text, label)
					}
					return
				}
				require.Contains(t, text, confirmed)
				require.Contains(t, text, indeterminate)
				require.Contains(t, text, "10% 3 1 50% 2 2 90% 1 3")
				require.Equal(t, 1, strings.Count(text, note))
				require.Contains(t, text, unavailable+" | 2")
			})
		}
	}
}
