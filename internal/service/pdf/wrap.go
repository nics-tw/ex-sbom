// SPDX-License-Identifier: MIT

package pdf

import (
	"strings"
	"unicode"
)

func (d *document) wrap(value string, width float64) []textLine {
	value = strings.ReplaceAll(strings.ReplaceAll(value, "\r\n", "\n"), "\r", "\n")
	var lines []textLine
	for _, paragraph := range strings.Split(value, "\n") {
		chars := []rune(strings.ReplaceAll(paragraph, "\t", "    "))
		glyphs := make([]textLine, len(chars))
		widths := make([]float64, len(chars))
		for i, ch := range chars {
			glyphs[i] = d.displayCharacter(ch)
			widths[i] = d.GetStringWidth(glyphs[i].display)
		}
		if len(chars) == 0 {
			lines = append(lines, textLine{})
		}
		for start := 0; start < len(chars); {
			end := lineBreak(chars, widths, start, width)
			lines = append(lines, joinTextLine(glyphs[start:end]))
			start = end
			for start < len(chars) && chars[start] == ' ' {
				start++
			}
		}
	}
	return lines
}

func lineBreak(chars []rune, widths []float64, start int, available float64) int {
	width := 0.0
	lastBreak := start
	for i := start; i < len(chars); i++ {
		if i > start && validBreak(chars[i-1], chars[i]) {
			lastBreak = i
		}
		if i > start && width+widths[i] > available {
			if lastBreak > start {
				return lastBreak
			}
			return i
		}
		width += widths[i]
	}
	return len(chars)
}

func validBreak(left, right rune) bool {
	if strings.ContainsRune("（「『【〈《〔［｛", left) || strings.ContainsRune("）」』】〉》〕］｝。，、：；％！？…", right) {
		return false
	}
	if left == ' ' {
		return true
	}
	// Preserve Latin identifiers, versions and CVEs; East Asian text wraps between characters.
	return eastAsian(left) || eastAsian(right)
}

func eastAsian(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana) ||
		r >= 0x3000 && r <= 0x303f || r >= 0xff01 && r <= 0xff60
}
