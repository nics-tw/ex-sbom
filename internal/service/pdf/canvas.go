// SPDX-License-Identifier: MIT

package pdf

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"io"
	"strings"
	"sync"

	"github.com/jung-kurt/gofpdf"
	"golang.org/x/image/font/sfnt"
)

// Noto Sans TC 2.004, weights 400 and 700 of https://github.com/google/fonts blob 82943579ad39c281212df8f14ac999824694a6ab.
var (
	//go:embed fonts/NotoSansTC-Regular.ttf.gz
	compressedRegular []byte
	//go:embed fonts/NotoSansTC-Bold.ttf.gz
	compressedBold []byte
)

type reportFonts struct {
	regular, bold []byte
	parsed        *sfnt.Font
}

var loadFonts = sync.OnceValues(func() (reportFonts, error) {
	regular, err := inflate(compressedRegular)
	if err != nil {
		return reportFonts{}, err
	}
	bold, err := inflate(compressedBold)
	if err != nil {
		return reportFonts{}, err
	}
	parsed, err := sfnt.Parse(regular)
	return reportFonts{regular: regular, bold: bold, parsed: parsed}, err
})

func inflate(compressed []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer reader.Close()
	return io.ReadAll(reader)
}

const (
	reportFont = "Noto Sans TC"
	pageHeight = 842.0
	pageLeft   = 48.0
	pageWidth  = 499.0
	pageRight  = pageLeft + pageWidth
	pageTop    = 58.0
	pageBottom = 790.0
	ruleHeight = 0.75
)

type alignment int

const (
	alignLeft alignment = iota
	alignCenter
	alignRight
)

type advanceKey struct {
	char rune
	bold bool
}

// Measuring needs a file of its own, because selecting a font writes to the current page.
type metrics struct {
	ruler       *gofpdf.Fpdf
	parsed      *sfnt.Font
	buffer      sfnt.Buffer
	known       map[rune]bool
	advances    map[advanceKey]float64
	substituted bool
}

type canvas struct {
	*gofpdf.Fpdf
	*metrics
	root    *element
	marks   map[int]int
	anchors map[string]anchor
	y       float64
	decor   func(section string)
}

func newFile(fonts reportFonts) (*gofpdf.Fpdf, error) {
	pdf := gofpdf.New("P", "pt", "A4", "")
	pdf.SetAutoPageBreak(false, 0)
	pdf.SetCellMargin(0)
	pdf.AddUTF8FontFromBytes(reportFont, "", fonts.regular)
	pdf.AddUTF8FontFromBytes(reportFont, "B", fonts.bold)
	if err := pdf.Error(); err != nil {
		return nil, fmt.Errorf("register report font: %w", err)
	}
	return pdf, nil
}

func newMetrics(fonts reportFonts) (*metrics, error) {
	ruler, err := newFile(fonts)
	return &metrics{ruler: ruler, parsed: fonts.parsed, known: map[rune]bool{}, advances: map[advanceKey]float64{}}, err
}

func newCanvas(fonts reportFonts, m *metrics) (*canvas, error) {
	pdf, err := newFile(fonts)
	return &canvas{
		Fpdf: pdf, metrics: m, root: &element{tag: "Document"}, marks: map[int]int{}, anchors: map[string]anchor{},
	}, err
}

func (m *metrics) supported(r rune) bool {
	supported, checked := m.known[r]
	if !checked {
		index, err := m.parsed.GlyphIndex(&m.buffer, r)
		supported = err == nil && index != 0 && r <= 0xffff
		m.known[r] = supported
	}
	return supported
}

func use(pdf *gofpdf.Fpdf, f font) {
	style := ""
	if f.bold {
		style = "B"
	}
	pdf.SetFont(reportFont, style, f.size)
}

func (m *metrics) advance(r rune, f font) float64 {
	key := advanceKey{r, f.bold}
	width, measured := m.advances[key]
	if !measured {
		use(m.ruler, font{size: 1000, bold: f.bold})
		width = m.ruler.GetStringWidth(string(r)) / 1000
		m.advances[key] = width
	}
	return width * f.size
}

func (c *canvas) newPage(section string) {
	c.AddPage()
	c.y = pageTop
	c.decor(section)
}

func (c *canvas) open(e *element) {
	if e == nil {
		c.RawWriteStr("/Artifact <</Type /Pagination>> BDC")
		return
	}
	page := c.PageNo()
	c.RawWriteStr(fmt.Sprintf("/%s <</MCID %d>> BDC", e.tag, c.marks[page]))
	e.children = append(e.children, child{page: page, mark: c.marks[page]})
	c.marks[page]++
}

func (c *canvas) artifact(draw func()) {
	c.RawWriteStr("/Artifact <</Type /Layout>> BDC")
	draw()
	c.RawWriteStr("EMC")
}

func (c *canvas) paragraph(e *element, p paragraph, x, y, width float64, f font, align alignment) {
	c.lines(e, p, 0, len(p.lines), x, y, width, f, align)
}

func (c *canvas) lines(e *element, p paragraph, from, to int, x, y, width float64, f font, align alignment) {
	if from >= to {
		return
	}
	use(c.Fpdf, f)
	c.SetTextColor(f.color[0], f.color[1], f.color[2])
	c.open(e)
	remaining := map[int]int{}
	for i, line := range p.lines {
		for _, r := range line.runs {
			if r.original == 0 {
				continue
			}
			if i >= from && i < to {
				remaining[r.original]++
			} else {
				remaining[r.original] = -len(p.lines) * 1000
			}
		}
	}
	joined := 0
	for i := from; i < to; i++ {
		line := p.lines[i]
		left := x
		switch align {
		case alignCenter:
			left += (width - line.width) / 2
		case alignRight:
			left += width - line.width
		}
		baseline := y + float64(i-from)*f.leading + f.leading/2 + 0.436*f.size - 0.5
		for _, r := range line.runs {
			whole := remaining[r.original] > 0
			switch {
			case r.original != 0 && whole && joined != r.original:
				c.actualText(p.originals[r.original-1])
				joined = r.original
			case !whole && r.shown != r.source:
				c.actualText(r.source)
			}
			c.Text(left, baseline, r.shown)
			switch {
			case joined != 0:
				remaining[joined]--
				if remaining[joined] == 0 {
					c.RawWriteStr("EMC")
					joined = 0
				}
			case r.shown != r.source:
				c.RawWriteStr("EMC")
			}
			for _, shown := range r.shown {
				left += c.advance(shown, f)
			}
		}
	}
	c.RawWriteStr("EMC")
}

func (c *canvas) actualText(value string) {
	c.RawWriteStr("/Span <</ActualText " + pdfText(value) + ">> BDC")
}

func (c *canvas) say(e *element, value string, x, y float64, f font) float64 {
	p := c.wrap(value, f, 10*pageWidth)
	c.paragraph(e, p, x, y, 0, f, alignLeft)
	return p.width()
}

func (c *canvas) linked(e *element, p paragraph, from, to int, x, y float64, f font, l link) {
	if e == nil {
		c.lines(nil, p, from, to, x, y, 0, f, alignLeft)
		return
	}
	target := e.add("Link", "")
	c.lines(target, p, from, to, x, y, 0, f, alignLeft)
	l.page, l.left, l.top = c.PageNo(), x, y
	l.right, l.bottom = x+p.width(), y+float64(to-from)*f.leading
	target.link = &l
}

func (c *canvas) mark(name string) {
	c.anchors[name] = anchor{page: c.PageNo(), top: c.y}
}

func (c *canvas) fill(x, y, width, height float64, tint color) {
	c.artifact(func() {
		c.SetFillColor(tint[0], tint[1], tint[2])
		c.Rect(x, y, width, height, "F")
	})
}

func (c *canvas) rule(y float64) {
	c.fill(pageLeft, y, pageWidth, ruleHeight, color{229, 231, 235})
}

func (c *canvas) outline(x, y, width, height, stroke float64, tint color) {
	c.SetDrawColor(tint[0], tint[1], tint[2])
	c.SetLineWidth(stroke)
	c.Rect(x+stroke/2, y+stroke/2, width-stroke, height-stroke, "D")
}

const (
	severityUnknown = iota
	severityNone
	severityLow
	severityMedium
	severityHigh
	severityCritical
	notQueried
)

func (c *canvas) severityMark(level int, centerX, centerY, size float64) {
	c.artifact(func() {
		half := size / 2
		tint := map[int]color{
			severityCritical: {153, 27, 27}, severityHigh: {154, 52, 18}, severityMedium: {133, 77, 14}, severityLow: {67, 56, 202},
		}[level]
		c.SetFillColor(tint[0], tint[1], tint[2])
		switch level {
		case severityCritical:
			c.Polygon([]gofpdf.PointType{{X: centerX, Y: centerY - half}, {X: centerX + half, Y: centerY}, {X: centerX, Y: centerY + half}, {X: centerX - half, Y: centerY}}, "F")
		case severityHigh:
			c.Polygon([]gofpdf.PointType{{X: centerX, Y: centerY - half*.75}, {X: centerX + half*.85, Y: centerY + half*.75}, {X: centerX - half*.85, Y: centerY + half*.75}}, "F")
		case severityMedium:
			c.RoundedRect(centerX-half*.93, centerY-half*.93, size*.93, size*.93, 1, "1234", "F")
		case severityLow:
			c.Circle(centerX, centerY, half*.93, "F")
		case notQueried:
			c.SetDrawColor(107, 114, 128)
			c.SetLineWidth(0.9)
			c.SetDashPattern([]float64{1.6, 1.6}, 0)
			c.Circle(centerX, centerY, half, "D")
			c.SetDashPattern(nil, 0)
		default:
			c.SetDrawColor(muted[0], muted[1], muted[2])
			c.SetLineWidth(0.9)
			c.RoundedRect(centerX-half*.8, centerY-half*.8, size*.8, size*.8, 0.8, "1234", "D")
		}
	})
}

func grouped(n int) string {
	digits := fmt.Sprint(n)
	for i := len(digits) - 3; i > 0; i -= 3 {
		digits = digits[:i] + "," + digits[i:]
	}
	return digits
}

func joinNonEmpty(separator string, values ...string) string {
	var kept []string
	for _, value := range values {
		if value != "" {
			kept = append(kept, value)
		}
	}
	return strings.Join(kept, separator)
}
