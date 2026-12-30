//go:build minirehs_regions

package secvec_tests

import (
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
)

func TestPendingScalarSpectrum(t *testing.T) {
	for _, sample := range []struct {
		s string
		k scalarKind
	}{{"1", cleanNumber}, {"-1", cleanNumber}, {"2234411", cleanNumber},
		{"blue12", cleanIdent}, {"blue_Grass-9", cleanIdent}, {strings.Repeat("f390AA3c", 8), cleanHex}} {
		var want, got secvec.PVec2x
		var deferred secvec.ProjectionKeys
		projectScalar([]byte(sample.s), sample.k, &want)
		projectScalarCandidate([]byte(sample.s), sample.k, &got, &deferred)
		if len(sample.s) > 1 && (deferred.Width == 0 || got == want) {
			t.Fatal("expected deferred transition spectrum", sample.s)
		}
		if deferred.Width != 0 {
			deferred.Finish(&got, nil)
		}
		for i, x := range want {
			if math.Float32bits(x) != math.Float32bits(got[i]) {
				t.Fatalf("%q dim %d got %v want %v", sample.s, i, got[i], x)
			}
		}
	}
}

func TestScalarPrefixAcrossQueuedFields(t *testing.T) {
	_, cfg := multiDefaults(t)
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	values := []string{
		"aBcD5678eFgH", "", "3", "01", "1234", "blue", "456789abcdeffedcba123456789abcde",
		"8", "1111111", "xx", "v.01", "s.2", "site.31", "q.2", "p.4", "seq.2", "m.2", "c.2", "t.4",
	}
	cfg.Selection = ragel.RegionSelection{MinK: len(values), MaxK: len(values)}
	for i := 0; i < len(values); i++ {
		values[0], values[i] = values[i], values[0]
		raw := []byte("GET /?v=" + strings.Join(values, "&v=") + " HTTP/1.1\r\n\r\n")
		r, err := secvec.EmbedHTTPMultiInto(raw, cfg, &w)
		if err != nil || len(r.Regions.Fields) != len(values) || r.Regions.Stats.PayloadBatches < 2 {
			t.Fatalf("round %d fields %d: %v", i, len(r.Regions.Fields), err)
		}
		for _, f := range r.Regions.Fields {
			got := f.Vector
			want := secvec.EmbedPayload2xString(values[f.Index])
			for j, x := range want[:secvec.Dim2xHasHTTPCtx] {
				if math.Float32bits(got[j]) != math.Float32bits(x) {
					t.Fatalf("round %d index %d dim %d got %g want %g", i, f.Index, j, got[j], x)
				}
			}
		}
	}
}

// The name heap retains a prefix even when values already occupy all
// final slots. Check that prefix before the workspace is reused.
func TestDeferredIdentifierSpectrum(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	cfg.DisableSparseActive = true
	var lazy, eager secvec.HTTPRegionWorkspace
	defer lazy.Close()
	defer eager.Close()
	probe := secvec.HTTPSelectionProbe{Selection: ragel.RegionSelection{MaxK: 4}, Visit: func(secvec.HTTPSelectionSample) {}}
	if err := eager.SetSelectionProbe(&probe); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ProductSKU", "shop.inventory.Display", "shop." + strings.Repeat("abc", 70)} {
		raw := []byte("GET /?" + name + "=7" + strings.Repeat("&item.display.Name=red%20blue&ProductSKU=9", 12) + " HTTP/1.1\r\n\r\n")
		got, tr, err := d.DetectTraceInto(raw, cfg, nil, &lazy, nil)
		late, names := lazy.IdentifierProjectionsInto(nil)
		if err != nil || late.Fields != 25 || len(names) == 0 || late.Deferred == featureplan.Eager {
			t.Fatalf("missing name competition for %q: %d, %v", name, late.Fields, err)
		}
		want, ref, err := d.DetectTraceInto(raw, cfg, nil, &eager, nil)
		early, reference := eager.IdentifierProjectionsInto(nil)
		if err != nil || early.Deferred || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(tr, ref) ||
			!reflect.DeepEqual(names, reference) {
			t.Fatalf("retained name changed for %q: %v", name, err)
		}
	}
}

func TestShortDecimalCompleteDomain(t *testing.T) {
	var global, wantGlobal secvec.HTTPGlobalVector
	for _, raw := range []string{"", "-", "-1", "+1", "1e3", "0.01", "12345", " 12", "1\x00", "1\xff"} {
		var v secvec.PVec2x
		if projectDecimal([]byte(raw), &v) || v != (secvec.PVec2x{}) {
			t.Fatalf("admitted %q", raw)
		}
	}
	var digits [4]byte
	for width, limit := 1, 10; width <= 4; width, limit = width+1, limit*10 {
		for value := range limit {
			q := value
			for i := width - 1; i >= 0; i-- {
				digits[i] = '0' + byte(q%10)
				q /= 10
			}
			raw := digits[:width]
			var got, want secvec.PVec2x
			if !projectDecimal(raw, &got) {
				t.Fatalf("rejected %q", raw)
			}
			projectScalar(raw, cleanNumber, &want)
			for i := range got {
				if math.Float32bits(got[i]) != math.Float32bits(want[i]) {
					t.Fatalf("changed %q feature %d", raw, i)
				}
			}
			global.ObserveDecimal(&got)
			(*secvec.HTTPPeakSelection)(nil).Observe(&wantGlobal, &want, secvec.LocQuery, 0, 0, ragel.SyntaxWindow{})
			if global != wantGlobal {
				t.Fatalf("changed running sums for %q", raw)
			}
		}
	}
}

func TestMorphologyFieldKeyScope(t *testing.T) {
	_, cfg, w := screenWorker(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	const value = "com.example.catalog.Product"
	for _, item := range []struct {
		key   string
		typed bool
	}{
		{"item", false}, {"row.@class", true}, {"record@type", false},
		{"row.inner.@type", true}, {"@type.name", false},
	} {
		raw := []byte("GET /list?" + item.key + "=" + value + " HTTP/1.1\r\nHost: catalog.invalid\r\n\r\n")
		r, err := d.DetectInto(raw, cfg, nil, w)
		if err != nil || r.Incomplete || (r.Regions.Stats.SerializedContent&secvec.SerializedJavaJSONPoly != 0) != item.typed {
			t.Fatalf("key %q, serialized %v, incomplete %v, err %v", item.key, r.Regions.Stats.SerializedContent, r.Incomplete, err)
		}
	}
}

// A dotted word followed by a nested escape and a backslash switches
// from morphology to full projection. Reusing the previous field's
// sparse feature assumptions can silently change the rank of i.
func TestHTTPFieldRankReuse(t *testing.T) {
	_, cfg := multiDefaults(t)
	cfg.Selection = ragel.RegionSelection{MinK: 8, MaxK: 8}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, query := range []string{
		`f=chapter.title&g=alphabet[[chapters\indexwords&h=page.next&i=alphabet%252541index\words`,
		"a=book.rev&b=plain&c=12&d=report.2020",
	} {
		raw := []byte("GET /?" + query + " HTTP/1.1\r\nHost: example.test\r\n\r\n")
		res, err := secvec.EmbedHTTPMultiInto(raw, cfg, &w)
		if err != nil {
			t.Fatal(err)
		}
		seen := 0
		for _, f := range res.Regions.Fields {
			if f.Identifier || f.Location != secvec.LocQuery {
				continue
			}
			v := (*secvec.PVec2x)(&f.Vector)
			evidence := v.HTTPRankEvidence()
			p := float32(rankSigmoid(rankRead(t, cfg.Ranker, v[:88], false).Margin))
			want := p*p + .125*evidence
			seen++
			if math.Float32bits(f.Rank) != math.Float32bits(want) {
				t.Fatalf("field %q rank %g want %g (evidence %g)", f.Name, f.Rank, want, evidence)
			}
		}
		if seen != 4 {
			t.Fatalf("ranked %d query values, want 4", seen)
		}
	}
}
