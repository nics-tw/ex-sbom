// SPDX-License-Identifier: MIT

package pdf

import (
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type color [3]int

var (
	ink   = color{17, 24, 39}
	muted = color{75, 85, 99}
	theme = color{0, 102, 102}
	alarm = color{153, 27, 27}
)

type font struct {
	size, leading float64
	bold          bool
	color         color
}

func (f font) in(c color) font {
	f.color = c
	return f
}

func (f font) strong() font {
	f.bold = true
	return f
}

var (
	bodyFont    = font{size: 9, leading: 13, color: ink}
	titleFont   = font{size: 13, leading: 18, bold: true, color: ink}
	headingFont = font{size: 11, leading: 16, bold: true, color: ink}
	entryFont   = font{size: 10, leading: 16, bold: true, color: ink}
	leadFont    = font{size: 10.5, leading: 17, color: ink}
	runningFont = font{size: 8, leading: 12, color: muted}
)

type glyph struct {
	source rune
	shown  string
	copied string
	width  float64
}

type run struct {
	shown, source string
	original      int
}

type textLine struct {
	separate bool
	runs     []run
	width    float64
}

type paragraph struct {
	lines     []textLine
	originals []string
}

func (p paragraph) height(f font) float64 {
	return float64(len(p.lines)) * f.leading
}

func (p paragraph) width() float64 {
	widest := 0.0
	for _, line := range p.lines {
		widest = max(widest, line.width)
	}
	return widest
}

func (m *metrics) wrap(value string, f font, width float64) paragraph {
	value = strings.NewReplacer("\r\n", "\n", "\r", "\n", "\t", "    ").Replace(value)
	var result paragraph
	for source := range strings.SplitSeq(value, "\n") {
		if last := len(result.lines) - 1; last >= 0 && result.lines[last].separate {
			result.lines[last].space()
		}
		glyphs := m.glyphs(source, f)
		var spans [][2]int
		for start := 0; start < len(glyphs); {
			end := lineEnd(glyphs, start, width)
			next := end
			for next < len(glyphs) && glyphs[next].source == ' ' {
				next++
			}
			if next == len(glyphs) {
				end = next
			}
			for end > start+1 && glyphs[end-1].source == ' ' {
				end--
			}
			spans = append(spans, [2]int{start, end})
			start = next
		}
		if len(spans) == 0 {
			result.lines = append(result.lines, textLine{})
		}
		originals := make([]int, len(glyphs))
		for i := 1; i < len(spans); i++ {
			split := spans[i][0]
			if split != spans[i-1][1] || eastAsian(glyphs[split-1].source) || eastAsian(glyphs[split].source) {
				continue
			}
			from, to := wordAround(glyphs, spans[i-1][0], split, spans[i][1])
			id := originals[from]
			if id == 0 {
				result.originals = append(result.originals, "")
				id = len(result.originals)
			}
			for n := from; n < to; n++ {
				if originals[n] == 0 {
					originals[n] = id
					result.originals[id-1] += glyphs[n].copied
				}
			}
		}
		for i, span := range spans {
			line := newLine(glyphs[span[0]:span[1]], originals[span[0]:span[1]])
			if i+1 < len(spans) && spans[i+1][0] > span[1] {
				line.space()
			}
			line.separate = !eastAsian(glyphs[span[1]-1].source)
			result.lines = append(result.lines, line)
		}
	}
	return result
}

func (p paragraph) spaced() paragraph {
	p.lines[len(p.lines)-1].space()
	return p
}

func (l *textLine) space() {
	last := &l.runs[len(l.runs)-1]
	last.shown += " "
	last.source += " "
}

func newLine(glyphs []glyph, originals []int) textLine {
	var line textLine
	replaced := func(g glyph) bool { return g.shown != g.copied }
	for i, g := range glyphs {
		line.width += g.width
		if i > 0 && originals[i] == originals[i-1] && replaced(g) == replaced(glyphs[i-1]) {
			last := &line.runs[len(line.runs)-1]
			last.shown += g.shown
			last.source += g.copied
			continue
		}
		line.runs = append(line.runs, run{shown: g.shown, source: g.copied, original: originals[i]})
	}
	return line
}

func wordAround(glyphs []glyph, start, split, end int) (int, int) {
	from, to := split-1, split+1
	for from > start && !naturalBreak(glyphs[from-1].source, glyphs[from].source) {
		from--
	}
	for to < end && !naturalBreak(glyphs[to-1].source, glyphs[to].source) {
		to++
	}
	return from, to
}

func lineEnd(glyphs []glyph, start int, available float64) int {
	width, natural, punctuation := 0.0, start, start
	for i := start; i < len(glyphs); i++ {
		if i > start {
			left, right := glyphs[i-1].source, glyphs[i].source
			switch {
			case i > 1 && left == ' ' && unicode.IsDigit(glyphs[i-2].source) && strings.ContainsRune("筆個頁", right):
			case naturalBreak(left, right):
				natural = i
			case identifierBreak(left, right):
				punctuation = i
			}
		}
		width += glyphs[i].width
		if i > start && width > available+0.01 && glyphs[i].source != ' ' {
			switch {
			case natural > start && !(punctuation > natural && wordWidth(glyphs, natural) > available):
				return natural
			case punctuation > start:
				return punctuation
			default:
				return i
			}
		}
	}
	return len(glyphs)
}

func wordWidth(glyphs []glyph, start int) float64 {
	width := glyphs[start].width
	for i := start + 1; i < len(glyphs) && !naturalBreak(glyphs[i-1].source, glyphs[i].source); i++ {
		width += glyphs[i].width
	}
	return width
}

func naturalBreak(left, right rune) bool {
	if strings.ContainsRune("（「『【〈《〔［｛", left) || strings.ContainsRune("）」』】〉》〕］｝。，、：；％！？…", right) {
		return false
	}
	return left == ' ' || eastAsian(left) && right != ' ' || eastAsian(right) && left != ' '
}

func identifierBreak(left, right rune) bool {
	const separators = "/-.:_"
	return strings.ContainsRune(separators, left) && !strings.ContainsRune(separators, right)
}

func eastAsian(r rune) bool {
	return unicode.In(r, unicode.Han, unicode.Hiragana, unicode.Katakana) ||
		r >= 0x3000 && r <= 0x303f || r >= 0xff01 && r <= 0xff60
}

func (m *metrics) glyphs(value string, f font) []glyph {
	result := make([]glyph, 0, len(value))
	for _, r := range value {
		g := glyph{source: r, shown: string(r), copied: string(r)}
		switch {
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			g.shown = fmt.Sprintf("[U+%04X]", r)
			g.copied = g.shown
		case !m.supported(r):
			g.shown = fmt.Sprintf("[U+%04X]", r)
			m.substituted = true
		}
		for _, shown := range g.shown {
			g.width += m.advance(shown, f)
		}
		result = append(result, g)
	}
	return result
}

func (m *metrics) measure(value string, f font) float64 {
	width := 0.0
	for _, g := range m.glyphs(value, f) {
		width += g.width
	}
	return width
}

func (m *metrics) fit(value string, f font, width float64, maxLines int) paragraph {
	runes := []rune(value)
	low, high := 0, min(len(runes), maxLines*400)
	if high == len(runes) {
		if p := m.wrap(value, f, width); len(p.lines) <= maxLines {
			return p
		}
	}
	for low < high {
		middle := (low + high + 1) / 2
		if len(m.wrap(string(runes[:middle])+"…", f, width).lines) <= maxLines {
			low = middle
		} else {
			high = middle - 1
		}
	}
	p := m.wrap(string(runes[:low])+"…", f, width)
	p.originals = []string{value}
	for i := range p.lines {
		for n := range p.lines[i].runs {
			p.lines[i].runs[n].original = 1
		}
	}
	return p
}

func (m *metrics) breakAtClauses(text string, f font, width float64) string {
	paragraphs := strings.Split(text, "\n")
	for i, paragraph := range paragraphs {
		if natural := len(m.wrap(paragraph, f, width).lines); natural > 1 {
			packed := m.pack(paragraph, f, width, natural)
			last := strings.LastIndex(packed, "\n") + 1
			paragraphs[i] = packed[:last] + m.withoutShortEnding(packed[last:], f, width)
		}
	}
	return strings.Join(paragraphs, "\n")
}

func (m *metrics) pack(paragraph string, f font, width float64, natural int) string {
	clauses, bracket := clauseEnds(paragraph)
	atClauses := m.packClauses(paragraph, clauses, f, width)
	atEither := m.packClauses(paragraph, slices.Sorted(slices.Values(append(slices.Clone(clauses), bracket))), f, width)
	limit := natural
	if strings.ContainsAny(paragraph, "，；。、（") {
		limit++
	}
	for lines := natural; lines <= limit; lines++ {
		for _, packed := range []string{atClauses, atEither} {
			if count := len(m.wrap(packed, f, width).lines); count <= lines && count == strings.Count(packed, "\n")+1 {
				return packed
			}
		}
	}
	if len(m.wrap(atClauses, f, width).lines) <= natural {
		return atClauses
	}
	return paragraph
}

func (m *metrics) withoutShortEnding(paragraph string, f font, width float64) string {
	lines := m.wrap(paragraph, f, width).lines
	if len(lines) < 2 || lines[len(lines)-1].letters() > 3 {
		return paragraph
	}
	clauses, bracket := clauseEnds(paragraph)
	for _, split := range append(clauses[max(0, len(clauses)-1):], bracket) {
		if split > 0 && m.measure(paragraph[split:], f) <= width {
			return strings.TrimRight(paragraph[:split], " ") + "\n" + paragraph[split:]
		}
	}
	return paragraph
}

func (m *metrics) packClauses(paragraph string, ends []int, f font, width float64) string {
	var lines []string
	start, last := 0, 0
	for _, end := range append(slices.Clone(ends), len(paragraph)) {
		if last > start && m.measure(strings.TrimRight(paragraph[start:end], " "), f) > width {
			lines = append(lines, strings.TrimRight(paragraph[start:last], " "))
			start = last
		}
		last = end
	}
	return strings.Join(append(lines, paragraph[start:]), "\n")
}

func (line textLine) letters() int {
	count := 0
	for _, r := range line.runs {
		for _, c := range r.source {
			if !unicode.IsPunct(c) && !unicode.IsSpace(c) {
				count++
			}
		}
	}
	return count
}

func clauseEnds(paragraph string) (clauses []int, bracket int) {
	depth := 0
	for i, r := range paragraph {
		end := i + utf8.RuneLen(r)
		switch r {
		case '（', '(':
			if depth == 0 {
				bracket = i
			}
			depth++
		case '）', ')':
			depth--
		case ',', ';', '.', '，', '；', '。', '、', '·':
			next := end + len(paragraph[end:]) - len(strings.TrimLeft(paragraph[end:], " "))
			if depth == 0 && next < len(paragraph) && (r > 127 || next > end) {
				clauses = append(clauses, next)
			}
		}
	}
	return clauses, bracket
}

func brief(name string, limit int) string {
	if runes := []rune(name); len(runes) > limit {
		return string(runes[:limit]) + "…"
	}
	return name
}
