// SPDX-License-Identifier: MIT

package pdf

import (
	"bytes"
	"errors"
	"fmt"
	"html"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
)

type element struct {
	tag, attributes string
	children        []child
	link            *link
}

type child struct {
	element    *element
	page, mark int
}

type link struct {
	page                     int
	left, top, right, bottom float64
	url, anchor, description string
}

type anchor struct {
	page int
	top  float64
}

func (e *element) add(tag, attributes string) *element {
	if e == nil {
		return nil
	}
	added := &element{tag: tag, attributes: attributes}
	e.children = append(e.children, child{element: added})
	return added
}

func pdfText(value string) string {
	var encoded strings.Builder
	encoded.WriteString("<FEFF")
	for _, unit := range utf16.Encode([]rune(value)) {
		fmt.Fprintf(&encoded, "%04X", unit)
	}
	encoded.WriteString(">")
	return encoded.String()
}

var (
	objectOffset  = regexp.MustCompile(`(?m)^(\d{10}) 00000 n`)
	toUnicodeLink = regexp.MustCompile(`/ToUnicode (\d+) 0 R`)
	infoLink      = regexp.MustCompile(`/Info (\d+ 0 R)`)
)

type pdfObjects struct {
	bodies map[int]string
	next   int
	info   string
}

func readObjects(raw []byte) (pdfObjects, error) {
	malformed := errors.New("unexpected PDF structure")
	start := bytes.LastIndex(raw, []byte("startxref\n"))
	if start < 0 {
		return pdfObjects{}, malformed
	}
	var table int
	if _, err := fmt.Sscanf(string(raw[start:]), "startxref\n%d", &table); err != nil || table >= start {
		return pdfObjects{}, malformed
	}
	trailer := string(raw[table:start])
	info := infoLink.FindStringSubmatch(trailer)
	if info == nil {
		return pdfObjects{}, malformed
	}
	offsets := []int{table}
	for _, entry := range objectOffset.FindAllStringSubmatch(trailer, -1) {
		offset, _ := strconv.Atoi(entry[1])
		offsets = append(offsets, offset)
	}
	slices.Sort(offsets)
	objects := pdfObjects{bodies: map[int]string{}, next: len(offsets), info: info[1]}
	for i, offset := range offsets[:len(offsets)-1] {
		if offsets[i+1] > table {
			return pdfObjects{}, malformed
		}
		header, body, _ := bytes.Cut(raw[offset:offsets[i+1]], []byte(" 0 obj\n"))
		id, err := strconv.Atoi(string(header))
		body, closed := bytes.CutSuffix(body, []byte("\nendobj\n"))
		if err != nil || !closed || id < 1 || id >= len(offsets) {
			return pdfObjects{}, malformed
		}
		objects.bodies[id] = string(body)
	}
	return objects, nil
}

// gofpdf cannot write characters outside the Basic Multilingual Plane in a title.
const titlePlaceholder = "title"

func (o *pdfObjects) add(body string) int {
	o.next++
	o.bodies[o.next-1] = body
	return o.next - 1
}

func (o *pdfObjects) stream(dictionary, content string) string {
	return fmt.Sprintf("<<%s/Length %d>>\nstream\n%s\nendstream", dictionary, len(content), content)
}

// gofpdf cannot write tagged PDF, so its finished file is extended.
func (c *canvas) tagged(raw []byte, language, title string) ([]byte, error) {
	objects, err := readObjects(raw)
	if err != nil {
		return nil, err
	}
	pages, catalog := map[int]int{}, 0
	for id := 1; id < objects.next; id++ {
		body := objects.bodies[id]
		switch {
		case strings.HasPrefix(body, "<</Type /Page\n"):
			pages[len(pages)+1] = id
		case strings.Contains(body, "/Title ("+titlePlaceholder+")") && strings.HasPrefix(objects.info, strconv.Itoa(id)+" "):
			objects.bodies[id] = strings.Replace(body, "("+titlePlaceholder+")", pdfText(title), 1)
		case strings.HasPrefix(body, "<<\n/Type /Catalog"):
			catalog = id
		case strings.HasPrefix(body, "<</Type /Font\n/Subtype /Type0"):
			if match := toUnicodeLink.FindStringSubmatch(body); match != nil {
				id, _ := strconv.Atoi(match[1])
				objects.bodies[id] = objects.stream("", unicodeMap())
			}
		}
	}
	if catalog == 0 || len(pages) != c.PageCount() {
		return nil, errors.New("unexpected PDF structure")
	}

	tree := objects.add("")
	parents := make([][]int, len(pages)+1)
	for page, count := range c.marks {
		parents[page] = make([]int, count)
	}
	annotations := make([][]string, len(pages)+1)
	var linkParents []int
	var write func(e *element, parent int) int
	write = func(e *element, parent int) int {
		id := objects.add("")
		var kids strings.Builder
		for _, k := range e.children {
			if k.element != nil {
				fmt.Fprintf(&kids, "%d 0 R ", write(k.element, id))
				continue
			}
			parents[k.page][k.mark] = id
			fmt.Fprintf(&kids, "<</Type /MCR /Pg %d 0 R /MCID %d>> ", pages[k.page], k.mark)
		}
		if l := e.link; l != nil {
			target := "/A <</S /URI /URI (" + escapeLiteral(l.url) + ")>>"
			if l.anchor != "" {
				to := c.anchors[l.anchor]
				target = fmt.Sprintf("/Dest [%d 0 R /XYZ %.2f %.2f null]", pages[to.page], pageLeft, pageHeight-to.top)
			}
			annotation := objects.add(fmt.Sprintf(
				"<</Type /Annot /Subtype /Link /Rect [%.2f %.2f %.2f %.2f] /Border [0 0 0] /F 4 /Contents %s /StructParent %d %s>>",
				l.left, pageHeight-l.bottom, l.right, pageHeight-l.top, pdfText(l.description), len(pages)+len(linkParents), target))
			annotations[l.page] = append(annotations[l.page], fmt.Sprintf("%d 0 R", annotation))
			linkParents = append(linkParents, id)
			fmt.Fprintf(&kids, "<</Type /OBJR /Pg %d 0 R /Obj %d 0 R>> ", pages[l.page], annotation)
		}
		objects.bodies[id] = fmt.Sprintf("<</Type /StructElem /S /%s /P %d 0 R %s/K [%s]>>", e.tag, parent, e.attributes, kids.String())
		return id
	}
	document := write(c.root, tree)

	var numbers strings.Builder
	for page := 1; page <= len(pages); page++ {
		fmt.Fprintf(&numbers, "%d [", page-1)
		for _, id := range parents[page] {
			fmt.Fprintf(&numbers, "%d 0 R ", id)
		}
		numbers.WriteString("] ")
		extra := fmt.Sprintf("/StructParents %d /Tabs /S ", page-1)
		if len(annotations[page]) > 0 {
			extra += "/Annots [" + strings.Join(annotations[page], " ") + "] "
		}
		objects.bodies[pages[page]] = "<<" + extra + objects.bodies[pages[page]][len("<<"):]
	}
	for i, id := range linkParents {
		fmt.Fprintf(&numbers, "%d %d 0 R ", len(pages)+i, id)
	}
	parentTree := objects.add("<</Nums [" + numbers.String() + "]>>")
	objects.bodies[tree] = fmt.Sprintf("<</Type /StructTreeRoot /K [%d 0 R] /ParentTree %d 0 R /ParentTreeNextKey %d>>",
		document, parentTree, len(pages)+len(linkParents))
	metadata := objects.add(objects.stream("/Type /Metadata /Subtype /XML ", documentMetadata(language, title)))
	objects.bodies[catalog] = fmt.Sprintf(
		"<</Lang (%s) /MarkInfo <</Marked true>> /ViewerPreferences <</DisplayDocTitle true>> /Metadata %d 0 R /StructTreeRoot %d 0 R",
		language, metadata, tree) + objects.bodies[catalog][len("<<"):]
	return objects.file(catalog), nil
}

func (o *pdfObjects) file(catalog int) []byte {
	var out, table bytes.Buffer
	// ISO 32000-1, 7.5.2 and 14.9.4 (binary comment, ActualText): https://opensource.adobe.com/dc-acrobat-sdk-docs/standards/pdfstandards/pdf/PDF32000_2008.pdf
	out.WriteString("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n")
	fmt.Fprintf(&table, "xref\n0 %d\n0000000000 65535 f \n", o.next)
	for id := 1; id < o.next; id++ {
		fmt.Fprintf(&table, "%010d 00000 n \n", out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", id, o.bodies[id])
	}
	start := out.Len()
	out.Write(table.Bytes())
	fmt.Fprintf(&out, "trailer\n<</Size %d /Root %d 0 R /Info %s>>\nstartxref\n%d\n%%%%EOF\n", o.next, catalog, o.info, start)
	return out.Bytes()
}

func escapeLiteral(value string) string {
	return strings.NewReplacer(`\`, `\\`, "(", `\(`, ")", `\)`).Replace(value)
}

// A bfrange may only vary its last byte (ISO 32000-1, 9.10.3), and gofpdf writes one for every character: https://opensource.adobe.com/dc-acrobat-sdk-docs/standards/pdfstandards/pdf/PDF32000_2008.pdf
func unicodeMap() string {
	var b strings.Builder
	b.WriteString("/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n" +
		"/CIDSystemInfo\n<</Registry (Adobe)\n/Ordering (UCS)\n/Supplement 0\n>> def\n" +
		"/CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n")
	for from := 0; from < 256; from += 100 {
		to := min(from+100, 256)
		fmt.Fprintf(&b, "%d beginbfrange\n", to-from)
		for high := from; high < to; high++ {
			fmt.Fprintf(&b, "<%02X00> <%02XFF> <%02X00>\n", high, high, high)
		}
		b.WriteString("endbfrange\n")
	}
	b.WriteString("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend")
	return b.String()
}

func documentMetadata(language, title string) string {
	return "<?xpacket begin=\"\uFEFF\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n" +
		`<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">` +
		`<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:pdfuaid="http://www.aiim.org/pdfua/ns/id/">` +
		`<dc:title><rdf:Alt><rdf:li xml:lang="x-default">` + html.EscapeString(title) + `</rdf:li></rdf:Alt></dc:title>` +
		`<dc:language><rdf:Bag><rdf:li>` + language + `</rdf:li></rdf:Bag></dc:language><pdfuaid:part>1</pdfuaid:part>` +
		"</rdf:Description></rdf:RDF></x:xmpmeta>\n<?xpacket end=\"w\"?>"
}
