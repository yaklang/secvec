//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"reflect"
	"testing"

	"github.com/yaklang/secvec"
)

func TestProjectionFieldTrace(t *testing.T) {
	e := testEdge(t, "catalog")
	var ref, w secvec.HTTPRegionWorkspace
	defer w.Close()
	defer ref.Close()
	for _, worker := range []*secvec.HTTPRegionWorkspace{&w, &ref} {
		if err := worker.SetEdgeSampleLimit(12); err != nil {
			t.Fatal(err)
		}
	}
	var trace []secvec.HTTPFieldTrace
	for _, request := range []string{
		"GET /items?select=name%2Cid&select=description HTTP/1.1\r\n\r\n",
		"POST /items HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nselect=name%2Cid&select=description",
	} {
		expected, before, err := e.CaptureInto([]byte(request), nil, &ref)
		if err != nil {
			t.Fatal(err)
		}
		r, o, fields, err := e.CaptureTraceInto([]byte(request), nil, &w, trace)
		if err != nil || !reflect.DeepEqual(r, expected) || !reflect.DeepEqual(o, before) || w.TraceState().Fields {
			t.Fatal("trace altered the edge observation", err)
		}
		trace = fields
		var names, values int
		for _, v := range fields {
			if v.Name != "select" {
				continue
			}
			switch v.Component {
			case "name":
				if v.Occurrence != names || v.Bytes != 6 {
					t.Fatal("keyword occurrence", v)
				}
				names++
			case "value":
				if v.Occurrence != values || v.Bytes != []int{9, 11}[values] {
					t.Fatal("value occurrence", v)
				}
				values++
			default:
				t.Fatal("keyword mixed with value")
			}
		}
		if values != 2 || names != 2 || o.Fields() < 2 {
			t.Fatal("missing evidence", values, names, o.Fields())
		}
	}
	for _, key := range []string{"select+column", "se%6cect", "select%20", "selecting"} {
		_, _, fields, err := e.CaptureTraceInto([]byte("GET /?"+key+"=a HTTP/1.1\r\n\r\n"), nil, &w, trace)
		if err != nil || len(fields) == 0 || fields[0].Component != "pair" {
			t.Fatalf("lost mixed view for %s", key)
		}
		trace = fields
	}
	r, _, fields, err := e.CaptureTraceInto([]byte("GET /?SeLeCt=check.oastify.com HTTP/1.1\r\n\r\n"), nil, &w, trace)
	if err != nil || !r.Base.Alert || r.Base.Evidence.Kind != secvec.HTTPBehaviorCallback || fields[0].Component != "value" {
		t.Fatal("lost value evidence", err)
	}
	if _, _, fields, err := e.CaptureTraceInto(nil, nil, &w, fields); err == nil || fields != nil || w.TraceState().Fields {
		t.Fatal("leaked trace after error")
	}
}

func TestTraceEqualityOrderAndEviction(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := secvec.DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1
	var trace []secvec.HTTPFieldTrace
	for _, raw := range []string{
		"GET /?x=1&x=check.oastify.com&x=2 HTTP/1.1\r\n\r\n",
		"POST /?x=1&x=hello&x=9 HTTP/1.1\r\nCookie: x=1; x=2\r\nContent-Type: application/json\r\n\r\n{\"x\":1,\"x\":\"hi\"}",
		"GET / HTTP/1.1\r\n\r\n",
		"GET /?x=1&x=check.oastify.com&x=2 HTTP/1.1\r\n\r\n",
	} {
		a, err := d.DetectInto([]byte(raw), cfg, nil, &ref)
		if err != nil {
			t.Fatal(err)
		}
		b, fields, err := d.DetectTraceInto([]byte(raw), cfg, nil, w, trace)
		if err != nil || !reflect.DeepEqual(a, b) || len(fields) != b.Regions.Stats.InputFields || w.TraceState().Fields {
			t.Fatal("trace affected detector", err)
		}
		trace = fields
		n := 0
		perLocation := map[secvec.ParamLocation]int{}
		for i, g := range trace {
			if g.Name != "x" || g.Occurrence != perLocation[g.Location] {
				t.Fatal("occurrence", i, g)
			}
			perLocation[g.Location]++
			if g.Rank == 0 {
				continue
			}
			r := b.Regions.Fields[g.Rank-1]
			if r.Index != i || r.Name != g.Name || r.Location != g.Location || r.Rank != g.RankScore {
				t.Fatal("rank disagrees", i, g)
			}
			n++
		}
		if n != len(b.Regions.Fields) {
			t.Fatal("extra retained fields")
		}
		if b.Evidence.Kind == secvec.HTTPBehaviorCallback {
			if b.Attribution.Source != secvec.HTTPAlertBehavior || b.Attribution.Index != 1 || b.Attribution.Location != secvec.LocQuery || trace[1].Occurrence != 1 || trace[0].Rank != 0 {
				t.Fatal("eviction lost original field ordinal")
			}
		}
	}
	cfg.Selection.MinK = 2
	if _, _, err := d.DetectTraceInto([]byte("a"), cfg, nil, w, trace); err == nil || w.TraceState().Fields {
		t.Fatal("invalid configuration retained trace")
	}
	for _, q := range trace {
		if q.Name != "" {
			t.Fatal("borrowed name retained after error")
		}
	}
	if _, _, err := d.DetectTraceInto(nil, cfg, nil, nil, nil); err == nil {
		t.Fatal("nil workspace")
	}
}

func TestTraceComponents(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, _ := secvec.DefaultHTTPDetector()
	b := []byte("POST /?page=2&a%20b=yes HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a(i)\":\"hello\",\"a(i)\":\"two\"}")
	_, f, err := d.DetectTraceInto(b, cfg, nil, w, nil)
	if err != nil || len(f) != 6 {
		t.Fatal(err, len(f))
	}
	if f[0].Component != "value" || f[1].Component != "pair" || f[2].Component != "name" || f[3].Component != "value" || f[2].Occurrence != 0 || f[3].Occurrence != 0 || f[4].Occurrence != 1 || f[5].Occurrence != 1 {
		t.Fatal("wrong component or duplicate ordinal", f)
	}
}

func TestScreenNameBudgetAndValueIsolation(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.DisableSparseActive = true
	d, _ := secvec.DefaultHTTPDetector()
	for _, test := range []struct {
		wire string
		loc  secvec.ParamLocation
	}{
		{"GET /?ProductSKU9=on HTTP/1.1\r\n\r\n", secvec.LocQuery},
		{"GET / HTTP/1.1\r\nCookie: ProductSKU9=on\r\n\r\n", secvec.LocCookie},
		{"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"ProductSKU9\":\"on\"}", secvec.LocBody},
		{"POST / HTTP/1.1\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nProductSKU9=on", secvec.LocBody},
	} {
		r, trace, e := d.DetectTraceInto([]byte(test.wire), cfg, nil, w, nil)
		if e != nil || r.Incomplete || r.Review || r.Alert || len(trace) != 2 || len(r.Regions.Fields) != 2 || r.Regions.Stats.PayloadBytes != len("ProductSKU9on") {
			t.Fatal(e, r.Regions.Stats, trace)
		}
		value, key := r.Regions.Fields[0], r.Regions.Fields[1]
		if value.Identifier || !key.Identifier || value.Name != key.Name || key.Location != test.loc || trace[key.Index].Component != "name" || trace[value.Index].Component != "value" {
			t.Fatal(trace)
		}
		c := cfg
		c.Selection.MinK, c.Selection.MaxK = 1, 1
		r, e = d.DetectInto([]byte(test.wire), c, nil, w)
		if e != nil || r.Incomplete || len(r.Regions.Fields) != 1 || r.Regions.Fields[0] != value || r.Regions.Deselected != 1 {
			t.Fatal("identifier displaced value", e)
		}
	}
	wire := []byte("GET /?x=1&ProductSKU9=on&tail=check.oastify.com HTTP/1.1\r\n\r\n")
	many := []byte("GET /?ProductSKU9=x&local.first_name=y&AppUserID=3 HTTP/1.1\r\n\r\n")
	got, err := d.DetectInto(many, cfg, nil, w)
	if err != nil || len(got.Regions.Fields) != cfg.Selection.MinK+1 || !got.Regions.Fields[2].Identifier || got.Incomplete || got.Regions.Deselected != 3 {
		t.Fatal("unexpected identifier budget", err, got.Regions.Stats, len(got.Regions.Fields))
	}
	c := cfg
	c.Selection.MinK = 0
	got, err = d.DetectInto(many, c, nil, w)
	if err != nil || len(got.Regions.Fields) != 0 || got.Incomplete || got.Regions.Deselected != 6 {
		t.Fatal("threshold-only selection", err, got.Regions.Stats)
	}
	for _, limit := range []string{"bytes", "fields", "both"} {
		c := cfg
		if limit != "bytes" {
			c.Limits.MaxRegions = 3
		}
		if limit != "fields" {
			c.Limits.MaxBytes = len("1oncheck.oastify.com")
		}
		r, trace, e := d.DetectTraceInto(wire, c, nil, w, nil)
		if e != nil || !r.Incomplete || !r.Alert || r.Evidence.Kind != secvec.HTTPBehaviorCallback || len(trace) != 3 || trace[r.Evidence.Index].Name != "tail" || r.Regions.Stats.OmittedFields != 1 {
			t.Fatal("lost value under shared limit", e, r.Regions.Stats, trace)
		}
	}
	cfg.Selection.MinK, cfg.Selection.MaxK, cfg.Selection.ExpandAt = 0, 0, 0
	r, e := d.DetectInto(wire, cfg, nil, w)
	if e != nil || r.Incomplete || len(r.Regions.Fields) != 4 || r.Regions.Deselected != 0 {
		t.Fatal("uncapped selection", e, r.Regions.Stats)
	}
}

func TestTracePlusOrigin(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const query = "POST /?k=x+y%2bz&b=plain&tag+name=x%2by HTTP/1.1\r\n"
	const body = "Cookie: tag=x+y%2bz; other=x%2by\r\nContent-Type: application/json\r\n\r\n" + `{"tag":"x+y%2bz"}`
	var trace []secvec.HTTPFieldTrace
	for pass := 0; pass < 2; pass++ {
		var r secvec.HTTPDetection
		r, trace, err = d.DetectTraceInto([]byte(query+body), cfg, nil, w, trace)
		if err != nil || r.Incomplete || len(trace) != 6 {
			t.Fatal("scan", err, len(trace))
		}
		for i, f := range trace {
			if f.FormPlus != (i == 0 || i == 2) || f.InferredPlus != (i == 3) || f.NormalizedBytes != [6]int{5, 0, 12, 5, 3, 5}[i] {
				t.Fatalf("field %d pass %d: %+v", i, pass, f)
			}
		}
	}
}

func TestWireSpanTrace(t *testing.T) {
	_, cfg, w := screenWorker(t)
	cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const raw = "POST /?k=x+y&k=x+y&tag+name=x%2by HTTP/1.1\r\nCookie: k=x+y\r\nContent-Type: application/json\r\n\r\n" + `{"k":"x+y","k":"x+y"}`
	var spans []secvec.HTTPFieldSpan
	var trace []secvec.HTTPFieldTrace
	var ref secvec.HTTPRegionWorkspace
	defer ref.Close()
	for _, b := range [][]byte{[]byte(raw), []byte("GET / HTTP/1.1\r\n\r\n"), []byte(raw)} {
		a, exp, err := d.DetectTraceInto(b, cfg, nil, &ref, nil)
		if err != nil {
			t.Fatal(err)
		}
		var got secvec.HTTPDetection
		got, trace, spans, err = d.DetectSpanTraceInto(b, cfg, nil, w, trace, spans)
		if err != nil || !reflect.DeepEqual(a, got) || len(trace) != len(exp) || len(spans) != len(trace) || w.TraceState().Wire {
			t.Fatal("changed trace", err, len(trace), len(spans))
		}
		prev := -1
		for i, f := range trace {
			s := spans[i]
			want := "x+y"
			if i == 2 {
				want = "tag+name=x%2by"
			}
			if f != exp[i] || s.Start <= prev || s.End-s.Start != f.Bytes || s.End > len(b) || string(b[s.Start:s.End]) != want {
				t.Fatalf("%d %+v %+v", i, f, s)
			}
			prev = s.Start
		}
	}
	// The same text occurs in a raw query and after dechunking. Never
	// attribute the decoded field to the visible copy in the query.
	const encoded = "POST /?k=blue HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\n\r\n2\r\nbl\r\n2\r\nue\r\n0\r\n\r\n"
	_, trace, spans, err = d.DetectSpanTraceInto([]byte(encoded), cfg, nil, w, trace, spans)
	if err != nil || len(trace) != 2 || len(spans) != 2 || spans[1] != (secvec.HTTPFieldSpan{}) || spans[0].End-spans[0].Start != 4 {
		t.Fatal(err, trace, spans)
	}
	if _, _, _, err := d.DetectSpanTraceInto(nil, cfg, nil, nil, nil, nil); err == nil {
		t.Fatal("nil workspace")
	}
}
