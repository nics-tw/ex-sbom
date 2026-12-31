// SPDX-License-Identifier: MIT

package pdf

import (
	"regexp"
	"strings"
)

const maxAdvisoryRunes = 600

var (
	listMark       = regexp.MustCompile(`^[-*+][ \t]+`)
	headingMark    = regexp.MustCompile(`^#{1,6}[ \t]+`)
	advisoryLink   = regexp.MustCompile(`\[([^]\n]+)\]\((?:[^()\n]|\([^()\n]*\))*\)`)
	emphasisMark   = regexp.MustCompile(`\*\*([^*\n]+)\*\*|\*([^*\n]+)\*`)
	underscoreMark = regexp.MustCompile(`(^|[[:space:][:punct:]])__(.+?)__($|[[:space:][:punct:]])|(^|[[:space:][:punct:]])_([^_\n]+)_($|[[:space:][:punct:]])`)
)

func advisoryText(markdown string) string {
	var parts []string
	heading, fence := "", ""
	shortened := false
	for line := range strings.SplitSeq(markdown, "\n") {
		line = strings.TrimSpace(line)
		delimiter := fenceDelimiter(line)
		if fence != "" {
			if len(delimiter) >= len(fence) && delimiter[0] == fence[0] && strings.TrimSpace(strings.TrimPrefix(line, delimiter)) == "" {
				fence = ""
			}
			continue
		}
		if delimiter != "" || strings.HasPrefix(line, "|") {
			fence, shortened = delimiter, true
			continue
		}
		text := strings.Join(strings.Fields(advisoryInline(listMark.ReplaceAllString(headingMark.ReplaceAllString(line, ""), "• "))), " ")
		if text == "" {
			continue
		}
		if headingMark.MatchString(line) {
			heading = strings.TrimRight(text, ":：#") + ":"
			continue
		}
		if heading != "" {
			parts = append(parts, heading)
			heading = ""
		}
		parts = append(parts, text)
	}
	text := []rune(strings.Join(parts, " "))
	if len(text) > maxAdvisoryRunes {
		text, shortened = text[:lastSentence(text)], true
	}
	result := strings.TrimSpace(string(text))
	if shortened && result != "" {
		result += " ..."
	}
	return result
}

func lastSentence(text []rune) int {
	for i := maxAdvisoryRunes - 1; i > 0; i-- {
		switch text[i] {
		case '。', '？', '！':
			return i + 1
		case '.', '?', '!':
			if text[i+1] == ' ' {
				return i + 1
			}
		}
	}
	return maxAdvisoryRunes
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
