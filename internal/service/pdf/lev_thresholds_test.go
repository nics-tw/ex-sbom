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
			{ID: "A", LEV: "0.0999", LEVMethod: first.RecentLEVMethod, LEVPartial: true},
			{ID: "B", LEV: "0.10", LEVMethod: first.LEVMethod, LEVPartial: true},
			{ID: "H", LEV: "0.1001", LEVMethod: first.LEVMethod, LEVPartial: true},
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
				note := d.label("A lower bound below it is inconclusive.", "下限低於門檻時，單靠下限無法判定。")
				if status == ssbom.LEVArchiveDisabled {
					require.Contains(t, text, d.label("Disabled at scan time", "掃描時未啟用"))
					for _, label := range []string{confirmed, indeterminate, unavailable} {
						require.NotContains(t, text, label)
					}
					return
				}
				require.Contains(t, text, confirmed)
				require.Contains(t, text, indeterminate)
				require.Contains(t, text, "10% 4 1 50% 2 3 90% 1 4")
				method := d.label("Ranking method and data limitations", "排序方法與資料限制")
				before, after, found := strings.Cut(text, method)
				require.True(t, found)
				require.NotContains(t, before, note)
				require.Equal(t, 1, strings.Count(after, note))
				for _, value := range []string{"9.99%", "10%", "10.01%"} {
					require.Contains(t, before, d.label("at least ", "至少 ")+value)
				}
				require.NotContains(t, before, "max(EPSS, KEV, LEV)")
				require.Contains(t, after, "max(EPSS, KEV, LEV)")
				require.Contains(t, text, unavailable+" | 2")
			})
		}
	}
}
