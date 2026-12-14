//go:build minirehs_regions

package secvec

import (
	"bytes"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestJSONLiteralContracts(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Type: application/json\r\n"
	for _, opts := range []HTTPFramingOptions{{}, {JSONSingleQuotes: true}, {JSONBareKeys: true}, {JSONSingleQuotes: true, JSONBareKeys: true}} {
		w.SetFramingOptions(opts)
		for _, tt := range []struct {
			body         string
			quoted, bare int
		}{
			{`{"name":"a'b"}`, 0, 0},
			{`{'name':'a"b','size':2}`, 3, 0},
			{`{item_2:[1,{"id":3}], _flag:true}`, 0, 2},
			{`{title:'热带水果',options:[{'$key':false}]}`, 2, 2},
		} {
			var want HTTPScanIssue
			if tt.quoted > 0 && !opts.JSONSingleQuotes || tt.bare > 0 && !opts.JSONBareKeys {
				want = HTTPJSONFraming
			}
			s := screenBody(t, cfg, w, h, []byte(tt.body), want).Regions.Stats
			if want == 0 && (s.JSONSingleQuoted != tt.quoted || s.JSONBareKeys != tt.bare || s.ProtocolAnomaly() != (tt.quoted+tt.bare > 0)) {
				t.Fatal(tt.body, s)
			}
		}
	}
	for _, media := range []string{"application/csp-report", "application/problem+json", "application/x-ndjson"} {
		screenBody(t, cfg, w, "Content-Type: "+media+"\r\n", []byte(`{item:'a'}`), HTTPJSONFraming)
	}
	for _, bad := range []string{
		`'text'`, `{2a:1}`, `{a:b}`, `{a:'yes',}`, `{a:'hi\there'}`, `{'x\'' :1}`, `{'key':1,foo}`, `{a:'x' 'b':2}`,
		`{a:1, "b": /* */ 2}`, `{'a':'b}`, `{a:'b'}{}`, `[word]`, `{a:[]]{b:2}`, "{a:'\xff'}", "{a:'\n'}", "{a:'\u2028'}",
	} {
		screenBody(t, cfg, w, h, []byte(bad), HTTPJSONFraming)
	}
	cfg.Limits.MaxRegions = 1
	screenBody(t, cfg, w, h, []byte(`{x:'one', y:'two'}`), HTTPFieldLimit)
}

func TestJSONLiteralOffsets(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(HTTPFramingOptions{JSONSingleQuotes: true, JSONBareKeys: true, JSONContainers: true})
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /items HTTP/1.1\r\nContent-Type: text/json\r\n\r\n" + `{name:'桌子', 'name':"Blue+White"}[{'color':'green'}]`)
	var m HTTPSourceMap
	r, fields, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &m)
	if err != nil || r.Incomplete || r.Regions.Stats.JSONRecordBreaks != 1 || r.Regions.Stats.JSONBareKeys != 1 || r.Regions.Stats.JSONSingleQuoted != 4 {
		t.Fatal(err, r.Regions.Stats)
	}
	var got []string
	for i, f := range fields {
		if f.Location != LocBody || f.Component != "value" {
			continue
		}
		w, e := m.Fields[i].Wire, m.Fields[i].Entity
		if w.Start >= w.End || w.Start != m.BodyStart+e.Start || w.End != m.BodyStart+e.End || w.End-w.Start != f.Bytes || f.FormPlus || f.InferredPlus {
			t.Fatal(i, f, m.Fields[i])
		}
		got = append(got, f.Name+"="+string(raw[w.Start:w.End]))
	}
	if strings.Join(got, ",") != "name=桌子,name=Blue+White,color=green" {
		t.Fatal(got)
	}
}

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
		_, depth := scanJSONLeaves2x(b, nil, "", &pb, new(httpTokenSketch), math.MaxInt, jsonSingleQuotes|jsonBareKeys)
		standard, ok := standardizeLiterals(b)
		want := ok && depth <= screenJSONDepth && json.Valid(standard)
		if (pb.stats.Issues&HTTPJSONFraming == 0) != want || pb.regions.used > 32*len(b) {
			t.Fatalf("want valid=%t issues=%#x depth=%d bytes=%d", want, pb.stats.Issues, depth, pb.regions.used)
		}
	})
}
