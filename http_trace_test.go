//go:build minirehs_regions

package secvec

import (
	"reflect"
	"testing"
)

func TestTraceEqualityOrderAndEviction(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	var ref HTTPRegionWorkspace
	defer ref.Close()
	cfg.Selection.MinK, cfg.Selection.MaxK = 1, 1
	var trace []HTTPFieldTrace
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
		if err != nil || !reflect.DeepEqual(a, b) || len(fields) != b.Regions.Stats.InputFields || w.trace != nil {
			t.Fatal("trace affected detector", err)
		}
		trace = fields
		n := 0
		perLocation := map[ParamLocation]int{}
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
		if b.Evidence.Kind == HTTPBehaviorCallback {
			if b.Attribution.Source != HTTPAlertBehavior || b.Attribution.Index != 1 || b.Attribution.Location != LocQuery || trace[1].Occurrence != 1 || trace[0].Rank != 0 {
				t.Fatal("eviction lost original field ordinal")
			}
		}
	}
	cfg.Selection.MinK = 2
	if _, _, err := d.DetectTraceInto([]byte("a"), cfg, nil, w, trace); err == nil || w.trace != nil {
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
	d, _ := DefaultHTTPDetector()
	b := []byte("POST /?page=2&a%20b=yes HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"a(i)\":\"hello\",\"a(i)\":\"two\"}")
	_, f, err := d.DetectTraceInto(b, cfg, nil, w, nil)
	if err != nil || len(f) != 6 {
		t.Fatal(err, len(f))
	}
	if f[0].Component != "value" || f[1].Component != "pair" || f[2].Component != "name" || f[3].Component != "value" || f[2].Occurrence != 0 || f[3].Occurrence != 0 || f[4].Occurrence != 1 || f[5].Occurrence != 1 {
		t.Fatal("wrong component or duplicate ordinal", f)
	}
}
