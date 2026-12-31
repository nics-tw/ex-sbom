// SPDX-License-Identifier: MIT

//go:build unit

package pdf

import (
	"bytes"
	"compress/zlib"
	"encoding/hex"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/stretchr/testify/require"
)

type readPage struct {
	visible, extracted string
	marked             []string
	placed             []placedText
}

type placedText struct {
	x, y, size float64
	text       string
}

type readReport struct {
	raw    []byte
	pages  []readPage
	tagged string
}

var pageContents = regexp.MustCompile(`/Contents (\d+) 0 R`)

func render(t *testing.T, report Report) readReport {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, Generate(&out, report))
	objects, err := readObjects(out.Bytes())
	require.NoError(t, err)
	result := readReport{raw: out.Bytes()}
	numbers := map[string]int{}
	for id := 1; id < objects.next; id++ {
		body := objects.bodies[id]
		if !strings.Contains(body, "/Type /Page\n") {
			continue
		}
		contents, err := strconv.Atoi(pageContents.FindStringSubmatch(body)[1])
		require.NoError(t, err)
		_, compressed, _ := strings.Cut(objects.bodies[contents], "stream\n")
		reader, err := zlib.NewReader(strings.NewReader(compressed))
		require.NoError(t, err)
		content, err := io.ReadAll(reader)
		require.NoError(t, err)
		numbers[strconv.Itoa(id)] = len(result.pages)
		result.pages = append(result.pages, readContent(t, content))
	}
	for _, body := range objects.bodies {
		if strings.HasPrefix(body, "<</Type /StructElem /S /Document ") {
			result.tagged = readTags(objects, result.pages, numbers, body)
		}
	}
	return result
}

var structureKid = regexp.MustCompile(`<</Type /MCR /Pg (\d+) 0 R /MCID (\d+)>>|<</Type /OBJR [^>]*>>|(\d+) 0 R`)

func readTags(objects pdfObjects, pages []readPage, numbers map[string]int, body string) string {
	attributes, kids, _ := strings.Cut(body, "/K [")
	var text strings.Builder
	for _, kid := range structureKid.FindAllStringSubmatch(kids, -1) {
		switch {
		case kid[2] != "":
			mark, _ := strconv.Atoi(kid[2])
			text.WriteString(pages[numbers[kid[1]]].marked[mark])
		case kid[3] != "":
			id, _ := strconv.Atoi(kid[3])
			text.WriteString(readTags(objects, pages, numbers, objects.bodies[id]))
		}
	}
	if strings.Contains(attributes, "/S /Link ") {
		return text.String()
	}
	return strings.TrimSuffix(text.String(), "\n") + "\n"
}

func readContent(t *testing.T, content []byte) readPage {
	t.Helper()
	var visible, extracted strings.Builder
	var placed []placedText
	var marked []string
	started := 0
	size := 0.0
	type sequence struct{ artifact, replaced bool }
	var open []sequence
	silent := func() bool {
		for _, s := range open {
			if s.artifact || s.replaced {
				return true
			}
		}
		return false
	}
	for len(content) > 0 {
		line, rest, _ := bytes.Cut(content, []byte("\n"))
		if start := bytes.Index(line, []byte(" Td (")); start >= 0 {
			from := len(line) - len(line[start:]) + len(" Td (")
			end := bytes.Index(content[from:], []byte(") Tj ET"))
			text := decodeText(content[from : from+end])
			visible.WriteString(text)
			at := placedText{size: size, text: text}
			_, err := fmt.Sscanf(string(line[bytes.Index(line, []byte("BT ")):]), "BT %f %f Td", &at.x, &at.y)
			require.NoError(t, err)
			placed = append(placed, at)
			if !silent() {
				extracted.WriteString(text)
			}
			_, rest, _ = bytes.Cut(content[from+end:], []byte("\n"))
		} else if bytes.HasSuffix(line, []byte(" Tf ET")) {
			fields := bytes.Fields(line)
			value, err := strconv.ParseFloat(string(fields[2]), 64)
			require.NoError(t, err)
			size = value
		} else if bytes.HasSuffix(line, []byte("BDC")) {
			s := sequence{artifact: bytes.HasPrefix(line, []byte("/Artifact"))}
			if _, actual, found := bytes.Cut(line, []byte("/ActualText <FEFF")); found {
				encoded, _, _ := bytes.Cut(actual, []byte(">"))
				value, err := hex.DecodeString(string(encoded))
				require.NoError(t, err)
				if !silent() {
					extracted.WriteString(decodeUTF16(value))
				}
				s.replaced = true
			}
			open = append(open, s)
		} else if bytes.Equal(line, []byte("EMC")) {
			require.NotEmpty(t, open)
			open = open[:len(open)-1]
			if len(open) == 0 {
				if content := extracted.String()[started:]; content != "" {
					marked = append(marked, content)
				}
				visible.WriteString("\n")
				extracted.WriteString("\n")
				started = extracted.Len()
			}
		}
		content = rest
	}
	require.Empty(t, open, "marked content must close on its page")
	return readPage{visible: visible.String(), extracted: extracted.String(), marked: marked, placed: placed}
}

func decodeText(escaped []byte) string {
	var value []byte
	for i := 0; i < len(escaped); i++ {
		if escaped[i] == '\\' && i+1 < len(escaped) {
			i++
			if escaped[i] == 'r' {
				value = append(value, '\r')
				continue
			}
		}
		value = append(value, escaped[i])
	}
	return decodeUTF16(value)
}

func decodeUTF16(value []byte) string {
	units := make([]uint16, len(value)/2)
	for i := range units {
		units[i] = uint16(value[2*i])<<8 | uint16(value[2*i+1])
	}
	return string(utf16.Decode(units))
}

func (r readReport) extracted() string {
	var all strings.Builder
	for _, page := range r.pages {
		all.WriteString(page.extracted)
	}
	return all.String()
}

func (r readReport) visible() string {
	var all strings.Builder
	for _, page := range r.pages {
		all.WriteString(page.visible)
	}
	return all.String()
}

func (r readReport) pageOf(text string) int {
	for i, page := range r.pages {
		if strings.Contains(page.extracted, text) {
			return i + 1
		}
	}
	return 0
}
