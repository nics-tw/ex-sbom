// SPDX-License-Identifier: MIT

package pdf

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

const maxAdvisoryRunes = 600

var (
	headingMark    = regexp.MustCompile(`^#{1,6}[ \t]+`)
	advisoryLink   = regexp.MustCompile(`\[([^]\n]+)\]\((?:[^()\n]|\([^()\n]*\))*\)`)
	emphasisMark   = regexp.MustCompile(`\*\*([^*\n]+)\*\*|\*([^*\n]+)\*`)
	underscoreMark = regexp.MustCompile(`(^|[[:space:][:punct:]])__(.+?)__($|[[:space:][:punct:]])|(^|[[:space:][:punct:]])_([^_\n]+)_($|[[:space:][:punct:]])`)
)

// Format advisory prose only; the underlying OSV notice stays in the snapshot.
func (d *document) advisoryText(markdown string) string {
	var lines []string
	fence := ""
	table := false
	for line := range strings.SplitSeq(markdown, "\n") {
		line = strings.TrimSpace(line)
		delim := fenceDelimiter(line)
		if fence != "" {
			if len(delim) >= len(fence) && delim[0] == fence[0] && strings.TrimSpace(strings.TrimPrefix(line, delim)) == "" {
				fence = ""
			}
			continue
		}
		if delim != "" {
			fence = delim
			table = false
			lines = append(lines, d.label("(Code example omitted)", "（程式碼範例已省略）"))
			continue
		}
		if strings.HasPrefix(line, "|") {
			if !table {
				lines = append(lines, d.label("(Table omitted)", "（表格已省略）"))
			}
			table = true
			continue
		}
		table = false
		if line == "" && (len(lines) == 0 || lines[len(lines)-1] == "") {
			continue
		}
		line = headingMark.ReplaceAllString(line, "")
		lines = append(lines, advisoryInline(line))
	}
	s := strings.TrimSpace(strings.Join(lines, "\n"))
	if utf8.RuneCountInString(s) <= maxAdvisoryRunes {
		return s
	}
	runes := []rune(s)
	end := maxAdvisoryRunes
	for i := end - 1; i >= 0; i-- {
		switch runes[i] {
		case '。', '？', '！', '\n':
			end = i + 1
		case '.', '?', '!':
			if !unicode.IsSpace(runes[i+1]) {
				continue
			}
			end = i + 1
		default:
			continue
		}
		break
	}
	excerpt := string(runes[:end])
	return strings.TrimSpace(excerpt) + d.label("… (See the original advisory for full details.)", "…（完整內容請見原始公告）")
}

// Keep identifiers inside code spans literal while removing prose markup.
func advisoryInline(line string) string {
	var out strings.Builder
	for {
		before, after, found := strings.Cut(line, "`")
		if link := advisoryLink.FindStringSubmatchIndex(line); link != nil && link[0] < len(before) {
			// A link label can itself contain a code span.
			out.WriteString(advisoryInline(line[:link[0]] + line[link[2]:link[3]]))
			line = line[link[1]:]
			continue
		}
		before = emphasisMark.ReplaceAllString(before, "${1}${2}")
		out.WriteString(underscoreMark.ReplaceAllString(before, "${1}${2}${3}${4}${5}${6}"))
		if !found {
			return out.String()
		}
		body := strings.TrimLeft(after, "`")
		delimiter := strings.Repeat("`", 1+len(after)-len(body))
		code, rest, closed := strings.Cut(body, delimiter)
		if !closed {
			out.WriteString(delimiter)
			line = body
			continue
		}
		out.WriteString(code)
		line = rest
	}
}

func fenceDelimiter(line string) string {
	if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
		return line[:len(line)-len(strings.TrimLeft(line, line[:1]))]
	}
	return ""
}
