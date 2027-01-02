//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec"
)

func TestJSONLiteralContracts(t *testing.T) {
	_, cfg, w := screenWorker(t)
	const h = "Content-Type: application/json\r\n"
	for _, opts := range []secvec.HTTPFramingOptions{{}, {JSONSingleQuotes: true}, {JSONBareKeys: true}, {JSONSingleQuotes: true, JSONBareKeys: true}} {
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
			var want secvec.HTTPScanIssue
			if tt.quoted > 0 && !opts.JSONSingleQuotes || tt.bare > 0 && !opts.JSONBareKeys {
				want = secvec.HTTPJSONFraming
			}
			s := screenBody(t, cfg, w, h, []byte(tt.body), want).Regions.Stats
			if want == 0 && (s.JSONSingleQuoted != tt.quoted || s.JSONBareKeys != tt.bare || s.ProtocolAnomaly() != (tt.quoted+tt.bare > 0)) {
				t.Fatal(tt.body, s)
			}
		}
	}
	for _, media := range []string{"application/csp-report", "application/problem+json", "application/x-ndjson"} {
		screenBody(t, cfg, w, "Content-Type: "+media+"\r\n", []byte(`{item:'a'}`), secvec.HTTPJSONFraming)
	}
	for _, bad := range []string{
		`'text'`, `{2a:1}`, `{a:b}`, `{a:'yes',}`, `{a:'hi\there'}`, `{'x\'' :1}`, `{'key':1,foo}`, `{a:'x' 'b':2}`,
		`{a:1, "b": /* */ 2}`, `{'a':'b}`, `{a:'b'}{}`, `[word]`, `{a:[]]{b:2}`, "{a:'\xff'}", "{a:'\n'}", "{a:'\u2028'}",
	} {
		screenBody(t, cfg, w, h, []byte(bad), secvec.HTTPJSONFraming)
	}
	cfg.Limits.MaxRegions = 1
	screenBody(t, cfg, w, h, []byte(`{x:'one', y:'two'}`), secvec.HTTPFieldLimit)
}

func TestJSONLiteralOffsets(t *testing.T) {
	_, cfg, w := screenWorker(t)
	w.SetFramingOptions(secvec.HTTPFramingOptions{JSONSingleQuotes: true, JSONBareKeys: true, JSONContainers: true})
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte("POST /items HTTP/1.1\r\nContent-Type: text/json\r\n\r\n" + `{name:'桌子', 'name':"Blue+White"}[{'color':'green'}]`)
	var m secvec.HTTPSourceMap
	r, fields, err := d.DetectSourceTraceInto(raw, cfg, nil, w, nil, &m)
	if err != nil || r.Incomplete || r.Regions.Stats.JSONRecordBreaks != 1 || r.Regions.Stats.JSONBareKeys != 1 || r.Regions.Stats.JSONSingleQuoted != 4 {
		t.Fatal(err, r.Regions.Stats)
	}
	var got []string
	for i, f := range fields {
		if f.Location != secvec.LocBody || f.Component != "value" {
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
