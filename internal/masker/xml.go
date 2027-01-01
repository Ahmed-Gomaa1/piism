package masker

import (
	"bufio"
	"encoding/xml"
	"fmt"
	"io"
	"strings"
)

func foldXMLName(n xml.Name) xml.Name {
	if n.Space != "" {
		return xml.Name{Local: n.Space + ":" + n.Local}
	}
	return xml.Name{Local: n.Local}
}

// MaskXML streams an XML document (such as ISO 20022 pacs.008 / camt.053 or goAML reports)
// using RawToken() so default and prefixed XML namespaces are preserved verbatim without
// duplicate xmlns attributes, surgically masking PII/secrets inside element text, attributes,
// and XML comments while keeping well-formed XML output.
func (m *Masker) MaskXML(r io.Reader, w io.Writer) (Stats, error) {
	br := bufio.NewReaderSize(r, 64*1024)
	// Strip optional leading UTF-8 BOM before <?xml ...?> declaration.
	if bom, err := br.Peek(3); err == nil && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF {
		_, _ = br.Discard(3)
	}

	dec := xml.NewDecoder(br)
	enc := xml.NewEncoder(w)

	var (
		stack   []string
		stats   Stats
		emitted bool
	)

	for {
		tok, err := dec.RawToken()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("decoding XML: %w", err)
		}

		switch t := tok.(type) {
		case xml.StartElement:
			emitted = true
			stack = append(stack, t.Name.Local)
			prefix := strings.Join(stack, ".")
			outStart := xml.StartElement{
				Name: foldXMLName(t.Name),
			}
			if len(t.Attr) > 0 {
				attrs := make([]xml.Attr, len(t.Attr))
				for i, a := range t.Attr {
					isXMLNS := strings.EqualFold(a.Name.Space, "xmlns") || strings.EqualFold(a.Name.Local, "xmlns")
					val := a.Value
					if !isXMLNS && strings.TrimSpace(val) != "" {
						masked, cnt := m.MaskField(prefix+".@"+a.Name.Local, val)
						if cnt > 0 {
							val = masked
							stats.TokensMasked += cnt
						}
					}
					attrs[i] = xml.Attr{
						Name:  foldXMLName(a.Name),
						Value: val,
					}
				}
				outStart.Attr = attrs
			}
			if err := enc.EncodeToken(outStart); err != nil {
				return stats, err
			}

		case xml.EndElement:
			emitted = true
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			if err := enc.EncodeToken(xml.EndElement{Name: foldXMLName(t.Name)}); err != nil {
				return stats, err
			}

		case xml.CharData:
			raw := string(t)
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				// Skip leading whitespace before <?xml ...?> so xml.Encoder accepts ProcInst first.
				if !emitted {
					continue
				}
				if err := enc.EncodeToken(t); err != nil {
					return stats, err
				}
				continue
			}
			emitted = true
			stats.RowsProcessed++
			col := strings.Join(stack, ".")
			if col == "" {
				col = "xml_text"
			}
			leadLen := strings.Index(raw, trimmed)
			lead := raw[:leadLen]
			trail := raw[leadLen+len(trimmed):]
			masked, cnt := m.MaskField(col, trimmed)
			stats.TokensMasked += cnt
			if err := enc.EncodeToken(xml.CharData([]byte(lead + masked + trail))); err != nil {
				return stats, err
			}

		case xml.Comment:
			emitted = true
			raw := string(t)
			masked, cnt := m.MaskString(raw)
			if cnt > 0 {
				stats.TokensMasked += cnt
				// XML comments cannot contain "--".
				masked = strings.ReplaceAll(masked, "--", "- -")
				if err := enc.EncodeToken(xml.Comment([]byte(masked))); err != nil {
					return stats, err
				}
			} else {
				if err := enc.EncodeToken(t); err != nil {
					return stats, err
				}
			}

		default:
			emitted = true
			if err := enc.EncodeToken(tok); err != nil {
				return stats, err
			}
		}
	}

	if err := enc.Flush(); err != nil {
		return stats, err
	}
	return stats, nil
}
