//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/internal/featureplan"
	"math"
	"reflect"
	"strings"
	"testing"
)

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
