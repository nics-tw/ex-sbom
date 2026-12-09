// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"unicode/utf8"

	ssbom "ex-sbom/internal/service/sbom"
	"github.com/stretchr/testify/require"
)

func TestAdvisoryPlainText(t *testing.T) {
	d := &document{language: TraditionalChinese}
	for _, c := range []struct{ in, want string }{
		{"", ""}, {"go_some_path in plain text", "go_some_path in plain text"},
		{"### Title\n**bold** *italic* `code` [info](https://example.org)", "Title\nbold italic code info"},
		{"Disable `__debug__` and ``*literal*``.", "Disable __debug__ and *literal*."},
		{"[`__debug__`](https://example.com) or `[id](https://example.org)`", "__debug__ or [id](https://example.org)"},
		{"A\n\n\nB", "A\n\nB"},
		{"~~~js\ncode\n~~~", "（程式碼範例已省略）"},
		{"| h | j |\n|---|---|\n| 1 | 2 |", "（表格已省略）"},
		{"field_name *italic phrase* field_name", "field_name italic phrase field_name"},
	} {
		require.Equal(t, c.want, d.advisoryText(c.in))
	}
	for _, prefix := range []string{"Versions before 1.2.3 ", "See config.option ", "See https://example.org/advisory "} {
		source := prefix + strings.Repeat("a", maxAdvisoryRunes)
		require.Equal(t, source[:maxAdvisoryRunes]+"…（完整內容請見原始公告）", d.advisoryText(source))
	}
	sentence := "Update to 1.2.3."
	require.Equal(t, sentence+"…（完整內容請見原始公告）",
		d.advisoryText(sentence+" "+strings.Repeat("a", maxAdvisoryRunes)))

	long := strings.Repeat("甲", 580) + "。" + strings.Repeat("乙", 80)
	require.Equal(t, strings.Repeat("甲", 580)+"。…（完整內容請見原始公告）", d.advisoryText(long))
	require.Equal(t, maxAdvisoryRunes+utf8.RuneCountInString("…（完整內容請見原始公告）"), utf8.RuneCountInString(d.advisoryText(strings.Repeat("甲", 800))))
}

func TestFindingAdvisoryReferencesAndRepeatedText(t *testing.T) {
	extract, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("pdftotext is required to verify the PDF advisory text")
	}
	for _, lang := range []string{English, TraditionalChinese} {
		d := &document{language: lang}
		v := ssbom.Vuln{ID: "CVE-2024-1111", Details: "### Summary\n\n```example\nfoo\n```\n| header | title |\n|---|---|\n[Unique explanation](https://example.com/markdown)", Aliases: []string{"GHSA-example"}, Published: "2026-02-03T01:02:03Z", AdvisoryURL: "https://example.org/advisory"}
		sameExcerpt := strings.Replace(v.Details, "https://example.com/markdown", "https://example.org/markdown", 1)
		var out bytes.Buffer
		bom := ssbom.FormattedSBOM{ComponentInfo: map[string]ssbom.Component{
			"p": {Name: "p", Version: "1", Vulns: []ssbom.Vuln{v}},
			"q": {Name: "q", Version: "2", Vulns: []ssbom.Vuln{
				v,
				{ID: v.ID, Details: sameExcerpt},
				{ID: v.ID, Details: "Distinct mitigation"},
				{ID: "unsafe", AdvisoryURL: "javascript:alert(1)"},
			}},
		}}
		require.NoError(t, Generate(&out, Report{Language: lang, SBOM: bom}))
		require.Contains(t, out.String(), "/URI (https://example.org/advisory)")
		require.NotContains(t, out.String(), "javascript:")
		cmd := exec.Command(extract, "-layout", "-", "-")
		cmd.Stdin = &out
		b, err := cmd.Output()
		require.NoError(t, err)
		s := string(b)
		require.Equal(t, 2, strings.Count(s, "Unique explanation"))
		require.Contains(t, s, "Distinct mitigation")
		for _, token := range []string{"###", "```", "](http", "| header"} {
			require.NotContains(t, s, token)
		}
		require.Equal(t, 1, strings.Count(s, d.label("See description under", "說明同前")))
		require.Contains(t, s, "GHSA-example")
		require.Contains(t, s, "2026-02-03")
		require.Equal(t, 2, strings.Count(s, d.label("Other identifiers", "其他識別碼")))
	}
}
