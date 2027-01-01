package reader

import (
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

// xmlStream streams XML documents (such as ISO 20022 pacs.008 / camt.053 or goAML banking reports)
// using Go's stdlib xml.Decoder in O(depth) memory, emitting dotted element paths and @attribute names.
type xmlStream struct {
	dec    *xml.Decoder
	stack  []string
	rowNum int
}

func newXMLStream(r io.Reader) *xmlStream {
	dec := xml.NewDecoder(r)
	dec.Strict = false // Tolerate common real-world HTML entities/minor XML quirks without aborting scans
	return &xmlStream{dec: dec}
}

func (x *xmlStream) Next() (Record, error) {
	for {
		tok, err := x.dec.Token()
		if err == io.EOF {
			return Record{}, io.EOF
		}
		if err != nil {
			return Record{}, fmt.Errorf("decoding XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			x.stack = append(x.stack, t.Name.Local)
			if len(t.Attr) > 0 {
				prefix := strings.Join(x.stack, ".")
				fields := make([]Field, 0, len(t.Attr))
				for _, a := range t.Attr {
					val := strings.TrimSpace(a.Value)
					if val == "" || strings.EqualFold(a.Name.Space, "xmlns") || strings.EqualFold(a.Name.Local, "xmlns") {
						continue
					}
					fields = append(fields, Field{
						Column: prefix + ".@" + a.Name.Local,
						Value:  val,
					})
				}
				if len(fields) > 0 {
					x.rowNum++
					return Record{RowNum: x.rowNum, Fields: fields}, nil
				}
			}

		case xml.EndElement:
			if len(x.stack) > 0 {
				x.stack = x.stack[:len(x.stack)-1]
			}

		case xml.CharData:
			text := strings.TrimSpace(string(t))
			if text == "" {
				continue
			}
			x.rowNum++
			col := strings.Join(x.stack, ".")
			if col == "" {
				col = "xml_text"
			}
			return Record{
				RowNum: x.rowNum,
				Fields: []Field{{Column: col, Value: text}},
			}, nil

		case xml.Comment:
			text := strings.TrimSpace(string(t))
			if text == "" {
				continue
			}
			x.rowNum++
			return Record{
				RowNum: x.rowNum,
				Fields: []Field{{Column: "xml_comment", Value: text}},
			}, nil
		}
	}
}
