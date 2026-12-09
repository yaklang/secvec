package secvec

import (
	"html"
	"strings"
)

const (
	// WAFTextBins is the size of the independent, hashed ingress text view.
	WAFTextBins   = 1 << 15
	wafTextWindow = 384
)

// AppendWAFTextTerms appends numerical character n-gram IDs from the observed
// request values. Repeated IDs represent repeated occurrences. Raw host,
// header and ordinary route names are outside this view.
func AppendWAFTextTerms(dst []uint16, method, target, media string, body []byte) ([]uint16, error) {
	t, _, err := wafRequestFields(method, target, media)
	if err != nil {
		return dst, err
	}
	return wafTextTerms(dst, t, body), nil
}

func wafTextTerms(dst []uint16, target string, body []byte) []uint16 {
	start := 0
	for start < len(target) {
		c := target[start]
		if !(c == '/' || c == '.' || c == '-' || c == '_' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9') {
			break
		}
		start++
	}
	dst = wafTextField(dst, target[start:])
	if len(body) > wafTextWindow {
		dst = wafTextSegment(dst, string(body[:wafTextWindow/2]))
		return wafTextSegment(dst, string(body[len(body)-wafTextWindow/2:]))
	}
	return wafTextSegment(dst, string(body))
}

func wafTextField(dst []uint16, s string) []uint16 {
	if len(s) > wafTextWindow {
		dst = wafTextSegment(dst, s[:wafTextWindow/2])
		return wafTextSegment(dst, s[len(s)-wafTextWindow/2:])
	}
	return wafTextSegment(dst, s)
}

func wafTextSegment(dst []uint16, s string) []uint16 {
	if len(s) == 0 {
		return dst
	}
	for pass := 0; pass < 2; pass++ {
		prev := s
		if strings.IndexByte(s, '%') >= 0 {
			s, _ = wafUnescape(s)
		}
		if strings.IndexByte(s, '&') >= 0 {
			s = html.UnescapeString(s)
		}
		if s == prev {
			break
		}
	}
	var history uint32
	var last byte
	n := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z':
			c += 'a' - 'A'
		case c >= '0' && c <= '9':
			c = '0'
		case c <= 32 || c == '+':
			c = ' '
		case c >= 128:
			c = 127
		}
		if c == last && (c == '0' || c == ' ' || c == 127) {
			continue
		}
		last = c
		history = history<<8 | uint32(c)
		n++
		if n >= 3 {
			u := (history & 0xffffff) * 0x9e3779b1
			dst = append(dst, uint16((u^(u>>16))&(WAFTextBins-1)))
		}
		if n >= 4 {
			u := history * 0x85ebca6b
			dst = append(dst, uint16((u^(u>>13))&(WAFTextBins-1)))
		}
	}
	return dst
}

// WAFFieldStats is the width of the bounded, field-local ingress shape view.
// The target and body each occupy one half of the vector.
const WAFFieldStats = 80

// EmbedWAFFieldStats summarizes the layout of encoded and decoded fields
// without keeping field values, client identifiers or route names.
func EmbedWAFFieldStats(method, target, media string, body []byte) ([WAFFieldStats]float32, error) {
	t, _, err := wafRequestFields(method, target, media)
	if err != nil {
		return [WAFFieldStats]float32{}, err
	}
	return wafFieldStats(t, body), nil
}
func wafFieldStats(target string, body []byte) [WAFFieldStats]float32 {
	var out [WAFFieldStats]float32
	fieldShape(target, out[:40])
	if len(body) > 0 {
		if len(body) > 2*wafTextWindow {
			fieldShape(string(body[:wafTextWindow]), out[40:])
			var end [40]float32
			fieldShape(string(body[len(body)-wafTextWindow:]), end[:])
			for i, v := range end {
				out[40+i] = max(out[40+i], v)
			}
		} else {
			fieldShape(string(body), out[40:])
		}
	}
	return out
}

func fieldShape(s string, v []float32) {
	if s == "" {
		return
	}
	if len(s) > 2*wafTextWindow {
		fieldShape(s[:wafTextWindow], v)
		var end [40]float32
		fieldShape(s[len(s)-wafTextWindow:], end[:])
		for i, x := range end {
			v[i] = max(v[i], x)
		}
		return
	}
	var raw [16]int
	first := len(s)
	run := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '/' {
			raw[12]++
		}
		if c == '?' {
			raw[13]++
		}
		if c == '=' || c == '&' {
			raw[14]++
		}
		if c != '%' || i+2 >= len(s) {
			run = 0
			continue
		}
		a, okA := hexValByte(s[i+1])
		b, okB := hexValByte(s[i+2])
		if !(okA && okB) {
			run = 0
			continue
		}
		c = a<<4 | b
		first = min(first, i)
		raw[0]++
		run++
		raw[11] = max(raw[11], run)
		switch {
		case c == '<' || c == '>':
			raw[1]++
		case c == '"' || c == '\'':
			raw[2]++
		case c < 32 || c == 127:
			raw[3]++
		case c == ' ':
			raw[4]++
		case c > 127:
			raw[5]++
		case c == '/' || c == '\\':
			raw[6]++
		case c == '%':
			raw[7]++
		case c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '_' || c == '-' || c == '~':
			raw[8]++
		case c == '=' || c == '&' || c == '?' || c == ':':
			raw[9]++
		default:
			raw[10]++
		}
		i += 2
	}
	v[0] = float32(raw[0]*3) / float32(len(s))
	for j := 1; j <= 10; j++ {
		v[j] = float32(raw[j]) / float32(max(1, raw[0]))
	}
	v[11] = float32(min(raw[11], 32)) / 32
	for j := 12; j <= 14; j++ {
		v[j] = float32(min(raw[j], 16)) / 16
	}
	v[15] = float32(first) / float32(len(s))
	d := s
	for n := 0; n < 2; n++ {
		prior := d
		if strings.IndexByte(d, '%') >= 0 {
			d, _ = wafUnescape(d)
		}
		if strings.IndexByte(d, '&') >= 0 {
			d = html.UnescapeString(d)
		}
		if d == prior {
			break
		}
	}
	var c [24]int
	inTag := false
	for i := 0; i < len(d); i++ {
		ch := d[i]
		switch ch {
		case '<':
			if inTag {
				c[21]++
			}
			if i > 0 {
				switch d[i-1] {
				case '\'', '"':
					c[16]++
				case '>':
					if i > 1 && (d[i-2] == '\'' || d[i-2] == '"') {
						c[17]++
					} else {
						c[18]++
					}
				}
			}
			c[0]++
			inTag = true
			j := i + 1
			if j < len(d) && d[j] == '/' {
				c[3]++
				j++
			}
			if j < len(d) && (d[j] >= 'a' && d[j] <= 'z' || d[j] >= 'A' && d[j] <= 'Z') {
				c[2]++
			}
			if i > 0 && (d[i-1] == '"' || d[i-1] == '\'' || d[i-1] == '>') {
				c[4]++
			}
		case '>':
			if !inTag {
				c[22]++
			}
			if i > 0 && d[i-1] == '/' {
				c[20]++
			}
			c[1]++
			inTag = false
		case '\'', '"':
			if !inTag {
				c[19]++
			}
			c[5]++
			if inTag {
				c[6]++
			}
		case '=':
			c[7]++
			if inTag {
				c[8]++
			}
		case '(', ')', '[', ']', '{', '}':
			c[9]++
		case ';', '|', '`':
			c[10]++
		case '\\':
			c[11]++
		case ' ', '\t', '\r', '\n':
			c[12]++
		default:
			if ch < 32 || ch == 127 {
				c[13]++
			}
			if ch >= 128 {
				c[14]++
			}
		}
	}
	if c[0] > 0 && c[3] > 0 && c[0] == c[1] {
		c[23] = 1
	}
	if inTag || c[0] != c[1] {
		c[15] = 1
	}
	for j, n := range c {
		v[j+16] = float32(min(n, 8)) / 8
	}
}
