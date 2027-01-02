//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"slices"
	"testing"
)

func TestHTTPValueCookieAndDelta(t *testing.T) {
	m, cfg := multiDefaults(t)
	cfg.Selection = ragel.RegionSelection{}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	const value = "lang%3Den%26n%3D%22a%22%26p%3D%28ok%29"
	raw := []byte("GET /shop HTTP/1.1\r\nCookie: session=" + value + "; other=" + value + "; n=123; link=a%252Fb; text=alpha%00beta; __type=abc\r\n\r\n")
	before := bytes.Clone(raw)
	r, e := m.InspectValuesInto(raw, cfg, nil, &w)
	if e != nil || len(r.Values) != 6 || r.Regions.Refocused != 0 || r.Regions.Stats.PayloadBatches != 1 {
		t.Fatalf("values=%d stats=%+v err=%v", len(r.Values), r.Regions.Stats, e)
	}
	items := map[string]secvec.HTTPValueVector{}
	for i, f := range r.Regions.Fields {
		v := r.Values[i]
		if f.Location != secvec.LocCookie || v[secvec.DimValueCookie] != 1 || !slices.Equal(v[:88], f.Vector[:88]) {
			t.Fatal("carrier or payload changed")
		}
		items[f.Name] = v
	}
	v := items["session"]
	if v != items["other"] || v[secvec.DimValueMixed] != 0 || v[secvec.DimValueQuotes] != 0 || v[secvec.DimValuePercent] <= 0 || v[secvec.DimValueDecodedPairs] != 1 || v[secvec.DimValueNewQuotes] != 1 || v[secvec.DimValueNewSeparators] != 1 || v[secvec.DimValueNewBrackets] != 1 || v[secvec.DimValueCompression] <= 0 {
		t.Fatal("incorrect raw/decoded cookie comparison")
	}
	if items["n"][secvec.DimValueDigits] != 1 || items["n"][secvec.DimValueDecoded] != 0 || items["link"][secvec.DimValueNewPath] != 1 || items["link"][secvec.DimValueLayers] < .5 || items["text"][secvec.DimValueNUL] != 1 || items["__type"][secvec.DimValueMixed] != 1 || items["__type"][secvec.DimValueLetters] != 0 {
		t.Fatal("scalar, nested, NUL or mixed-key evidence")
	}
	if !bytes.Equal(raw, before) {
		t.Fatal("input changed")
	}
}
