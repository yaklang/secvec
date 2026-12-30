//go:build minirehs_regions

package secvec_tests

import (
	sv "github.com/yaklang/secvec"
	"math"
	"testing"
)

func semanticFactsFixture(t testing.TB) (*sv.HTTPDetector, sv.HTTPMultiConfig, *sv.PayloadSemanticRankModel) {
	t.Helper()
	d, err := sv.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := sv.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := semanticFixture()
	teacher, err := sv.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	return d, cfg, teacher
}

func TestSemanticFactsNoInput(t *testing.T) {
	d, cfg, teacher := semanticFactsFixture(t)
	var w sv.HTTPSemanticWorkspace
	defer w.Close()
	var empty sv.HTTPSemanticFacts
	var bad sv.HTTPSemanticVector
	bad[0] = 3
	if empty.ProjectInto(0, &bad) || bad[0] != 3 {
		t.Fatal("empty semantic observations wrote a result")
	}
	raw := []byte("POST /list?title=blue%20sky+today&note=first%2Bsecond HTTP/1.1\r\nHost: example.invalid\r\nCookie: theme=pale%20blue; lang=en\r\nContent-Type: application/json\r\n\r\n{\"title\":\"snow\\u0020and ice\",\"count\":7}")
	_, q, view, err := d.SemanticFactsInto(raw, cfg, nil, &w, sv.HTTPInputComplete, teacher)
	if err != nil || view.Len() != q.Scored || q.Scored < 2 {
		t.Fatalf("observed %d scored %d err %v", view.Len(), q.Scored, err)
	}
	fields := w.Selection()
	f := view.Capture()
	clear(raw)
	if _, _, _, err := d.SemanticFactsInto([]byte("GET /?name=oak HTTP/1.1\r\nHost: example.invalid\r\n\r\n"), cfg, nil, &w, sv.HTTPInputComplete, teacher); err != nil {
		t.Fatal(err)
	}
	if f.ProjectInto(-1, &bad) || f.ProjectInto(f.Len(), &bad) || f.ProjectInto(0, nil) || bad[0] != 3 {
		t.Fatal("invalid destination or index accepted")
	}
	var global sv.HTTPGlobalVector
	if !f.Global.ProjectInto(&global) {
		t.Fatal("missing request facts")
	}
	var peaks [11]float32
	for j := f.Len() - 1; j >= 0; j-- {
		src, ok := f.Source(j)
		if !ok || src.Rank < 1 || src.Rank > len(fields.Fields) {
			t.Fatal("rank", j)
		}
		kept := &fields.Fields[src.Rank-1]
		if kept.Index != src.Index || src.Location != kept.Location || fields.Spans[src.Index] != src.Wire {
			t.Fatal("source identity", j)
		}
		p, ok := f.Parameter(j)
		var field sv.HTTPParamVector
		var v sv.HTTPSemanticVector
		if !ok || !p.ProjectInto(&field) || !f.ProjectInto(j, &v) {
			t.Fatal("incomplete field", j)
		}
		for k, x := range field {
			if math.Float32bits(x) != math.Float32bits(kept.Vector[k]) {
				t.Fatal("parameter", j, k)
			}
			if k < 88 && math.Float32bits(x) != math.Float32bits(v[k]) || k >= 88 && k < 120 && math.Float32bits(x) != math.Float32bits(v[104+k-88]) {
				t.Fatal("field context", j, k)
			}
		}
		for k, x := range global {
			if math.Float32bits(v[k+191]) != math.Float32bits(x) {
				t.Fatal("global", j, k)
			}
		}
		if v[358] != float32(q.Scored) || v[359] != float32(len(fields.Fields)-q.Scored) {
			t.Fatal("peer counts")
		}
		if j == f.Len()-1 {
			copy(peaks[:], v[360:371])
		}
		for k, x := range v[360:371] {
			if x != peaks[k] {
				t.Fatal("peer peaks")
			}
		}
		for k, x := range v[sv.HTTPSemanticWidth:] {
			if math.Float32bits(x) != 0 {
				t.Fatal("padding", k)
			}
		}
	}
	if _, _, _, err := d.SemanticFactsInto(nil, cfg, nil, &w, sv.HTTPInputComplete, nil); err == nil {
		t.Fatal("missing teacher accepted")
	}
	if fields := w.Selection(); len(fields.Fields) != 0 {
		t.Fatal("failed request exposed previous selection")
	}
}

// The model learned the physical part layout. Its filename coordinates
// must not turn an embedded example into an authoritative upload.
func TestSemanticFactsPartLayout(t *testing.T) {
	d, cfg, teacher := semanticFactsFixture(t)
	w := new(sv.HTTPSemanticWorkspace)
	defer w.Close()
	const body = "--paper\r\nContent-Disposition: form-data; name=\"note\"; filename=\"fig.txt\"\r\n\r\nblue sky\r\n--paper--\r\n"
	for _, x := range []struct{ media, container string }{
		{"text/plain; charset=utf-8", "text"},
		{"multipart/form-data; boundary=paper", "multipart"},
		{"text/plain; charset=utf-8", "text"},
	} {
		raw := []byte(post(x.media, body))
		_, _, f, err := d.SemanticFactsInto(raw, cfg, nil, w, sv.HTTPInputComplete, teacher)
		if err != nil {
			t.Fatal(err)
		}
		var seen int
		for j := 0; j < f.Len(); j++ {
			src, ok := f.Source(j)
			if !ok {
				t.Fatal("missing origin")
			}
			if src.Location != sv.LocBody {
				continue
			}
			var v sv.HTTPSemanticVector
			if !f.ProjectInto(j, &v) || src.Container != x.container || src.Framing != "multipart" || v[143] != 1 || v[149]+v[150] != 1 || v[149] != v[158] {
				t.Fatalf("container=%q part=%g filename=%g content=%g name flag=%g", src.Container, v[143], v[149], v[150], v[158])
			}
			seen += int(v[149]) + 2*int(v[150])
		}
		if seen != 3 {
			t.Fatalf("part observations %d", seen)
		}
	}
}
