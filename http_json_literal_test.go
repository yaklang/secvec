//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"github.com/yaklang/secvec/plans"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

// The offline oracle translates literal syntax into standard JSON without
// using the streaming grammar or any of its token classification helpers.
func standardizeLiterals(b []byte) ([]byte, bool) {
	var out []byte
	for i := 0; i < len(b); {
		start := i
		c := b[i]
		switch {
		case c == '"':
			i++
			for i < len(b) {
				t := b[i]
				i++
				if t == '\\' && i < len(b) {
					i++
				} else if t == '"' {
					break
				}
			}
		case c == '\'':
			last := bytes.IndexByte(b[i+1:], '\'')
			if last < 0 {
				return nil, false
			}
			v := b[i+1 : i+1+last]
			if !utf8.Valid(v) || bytes.ContainsAny(v, "\\\u2028\u2029") {
				return nil, false
			}
			for _, ch := range v {
				if ch < 32 {
					return nil, false
				}
			}
			q, _ := json.Marshal(string(v))
			out = append(out, q...)
			i += 2 + last
			continue
		case c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '$':
			for i < len(b) && strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_$", rune(b[i])) {
				i++
			}
			tail := bytes.TrimLeft(b[i:], " \r\n\t")
			if len(tail) > 0 && tail[0] == ':' {
				out = append(out, '"')
				out = append(out, b[start:i]...)
				out = append(out, '"')
				continue
			}
		default:
			i++
		}
		out = append(out, b[start:i]...)
	}
	return out, utf8.Valid(out)
}

func FuzzJSONLiteralFraming(f *testing.F) {
	for _, s := range []string{`{a:'x',b:[12,{'c':'y'}]}`, `[{"xx":"a'b"},true]`, `{true:1.25e-16}`, `{a:'\''}`, `['"', null, {}]`, `{a:"red"}`, `{x:1,}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 4096 || b[0] != '{' && b[0] != '[' {
			return
		}
		var v httpParamViews
		pb := httpParamBatch{regions: &httpRegionBudget{screen: true, decodeBytes: 8192}, views: &v}
		pb.init()
		_, depth := collectDocumentEvents(b, &pb, plans.JSONSingleQuotes|plans.JSONBareKeys, math.MaxInt)
		standard, ok := standardizeLiterals(b)
		want := ok && depth <= plans.JSONDepthLimit && json.Valid(standard)
		if (pb.stats.Issues&HTTPJSONFraming == 0) != want || pb.regions.used > 32*len(b) {
			t.Fatalf("want valid=%t issues=%#x depth=%d bytes=%d", want, pb.stats.Issues, depth, pb.regions.used)
		}
	})
}
