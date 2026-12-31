// SPDX-License-Identifier: MIT

package pdf

const (
	columnHeader = "/A <</O /Table /Scope /Column>> "
	rowHeader    = "/A <</O /Table /Scope /Row>> "
	groupHeader  = "/A <</O /Table /Scope /Row /ColSpan 5>> "

	headerHeight = 19.0
	groupHeight  = 24.5
	cellPadding  = 3.0

	continuedHeight = 32.0
)

var (
	headerTint = color{229, 243, 243}
	columnFont = bodyFont.strong()
)

type column struct {
	x, width float64
	title    string
}

type block struct {
	text       paragraph
	font       font
	left, top  float64
	mark       int
	markCenter float64
	markSize   float64
	link       link
}

type cell struct {
	blocks []block
	header bool
}

func (b block) bottom() float64 {
	return b.top + b.text.height(b.font)
}

func (c cell) height() float64 {
	height := 0.0
	for _, b := range c.blocks {
		height = max(height, b.bottom())
	}
	return height
}

func (c cell) add(b block, gap float64) cell {
	if len(c.blocks) > 0 {
		b.top += c.height() + gap
	}
	c.blocks = append(c.blocks[:len(c.blocks):len(c.blocks)], b)
	return c
}

func (c *canvas) textCell(value string, f font, width float64) cell {
	return cell{blocks: []block{{text: c.wrap(value, f, width), font: f}}}
}

type table struct {
	*canvas
	columns  []column
	element  *element
	padding  float64
	section  string
	resume   func()
	groupRow func(repeated bool)
	started  bool
}

func (c *canvas) newTable(section string, columns []column, resume func()) *table {
	return &table{canvas: c, columns: columns, element: c.root.add("Table", ""), padding: cellPadding, section: section, resume: resume}
}

func (t *table) header() {
	if t.columns[0].title == "" {
		return
	}
	var row *element
	if !t.started {
		row = t.element.add("TR", "")
		t.started = true
	}
	t.fill(pageLeft, t.y, pageWidth, headerHeight, headerTint)
	for _, col := range t.columns {
		t.paragraph(row.add("TH", columnHeader), t.wrap(col.title, columnFont, pageWidth), col.x, t.y+cellPadding, col.width, columnFont, alignLeft)
	}
	t.y += headerHeight
}

func (t *table) rowHeight(cells []cell) float64 {
	height := 0.0
	for _, cell := range cells {
		height = max(height, cell.height())
	}
	return height + 2*t.padding + ruleHeight
}

func (t *table) nextPage() {
	t.newPage(t.section)
	t.resume()
	t.header()
	if t.groupRow != nil {
		t.groupRow(true)
	}
}

func (t *table) row(cells []cell) {
	height := t.rowHeight(cells)
	if t.y+height > pageBottom {
		if height > pageBottom-t.freshTop() {
			t.splitRow(cells)
			return
		}
		t.nextPage()
	}
	row := t.element.add("TR", "")
	top := t.y + t.padding
	for i, cell := range cells {
		elements := cell.tagged(row)
		for n, b := range cell.blocks {
			t.block(elements[n], b, 0, len(b.text.lines), t.columns[i].x+b.left, top+b.top)
		}
	}
	t.y += height
	t.rule(t.y - ruleHeight)
}

func (t *table) freshTop() float64 {
	top := pageTop + continuedHeight + headerHeight
	if t.groupRow != nil {
		top += groupHeight
	}
	return top
}

func (c cell) tagged(row *element) []*element {
	tag, attributes := "TD", ""
	if c.header {
		tag, attributes = "TH", rowHeader
	}
	parent := row.add(tag, attributes)
	elements := make([]*element, len(c.blocks))
	for i := range elements {
		elements[i] = parent
		if len(elements) > 1 {
			elements[i] = parent.add("P", "")
		}
	}
	return elements
}

func (t *table) block(e *element, b block, from, to int, x, y float64) {
	if from == 0 && b.mark != 0 {
		t.severityMark(b.mark-1, x+b.markCenter-b.left, y+b.font.leading/2, b.markSize)
	}
	if b.link != (link{}) {
		t.linked(e, b.text, from, to, x, y, b.font, b.link)
		return
	}
	t.lines(e, b.text, from, to, x, y, 0, b.font, alignLeft)
}

func (t *table) splitRow(cells []cell) {
	if t.y+cellPadding+3*bodyFont.leading > pageBottom {
		t.nextPage()
	}
	row := t.element.add("TR", "")
	elements := make([][]*element, len(cells))
	for i, cell := range cells {
		elements[i] = cell.tagged(row)
	}
	type position struct{ block, line int }
	done := make([]position, len(cells))
	for first := true; ; first = false {
		if !first {
			t.nextPage()
		}
		top, lowest, unfinished := t.y+cellPadding, t.y, false
		for i, cell := range cells {
			y, from := top, done[i]
			repeated := from.block == len(cell.blocks)
			if repeated {
				from = position{}
			}
			for ; from.block < len(cell.blocks); from = (position{block: from.block + 1}) {
				b := cell.blocks[from.block]
				if b.top > 0 && from.block > 0 && from.line == 0 {
					y += b.top - cell.blocks[from.block-1].bottom()
				}
				rows := min(len(b.text.lines)-from.line, max(0, int((pageBottom-cellPadding-y)/b.font.leading)))
				target := elements[i][from.block]
				if repeated {
					target = nil
				}
				t.block(target, b, from.line, from.line+rows, t.columns[i].x+b.left, y)
				y += float64(rows) * b.font.leading
				lowest = max(lowest, y)
				if from.line+rows < len(b.text.lines) {
					from.line += rows
					break
				}
			}
			if !repeated {
				done[i] = from
				unfinished = unfinished || from.block < len(cell.blocks)
			}
		}
		t.y = lowest + cellPadding + ruleHeight
		t.rule(t.y - ruleHeight)
		if !unfinished {
			break
		}
	}
}

func (c *canvas) facts(section string, rows [][2]string, valueLeft float64) {
	t := c.newTable(section, []column{{x: 52, width: valueLeft - 60}, {x: valueLeft, width: 543 - valueLeft}}, func() {})
	for _, row := range rows {
		name := c.textCell(row[0], columnFont, t.columns[0].width)
		name.header = true
		t.row([]cell{name, c.textCell(c.breakAtClauses(row[1], bodyFont, t.columns[1].width), bodyFont, t.columns[1].width)})
	}
}
