//go:build minirehs_regions && secvec_accuracy_wip

package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"reflect"
	"sync"
	"testing"
)

func TestFieldRankReuse(t *testing.T) {
	m, err := secvec.DecodeHTTPFieldRankModel(fieldBundle(fieldForest(128, 0, .5), fieldForest(88, 0, -.5)))
	if err != nil {
		t.Fatal(err)
	}
	d, cfg, w := screenWorker(t)
	cfg.Selection = ragel.RegionSelection{MinK: 4, MaxK: 4}
	var plain secvec.HTTPRegionWorkspace
	defer plain.Close()
	raw := []byte("POST /?q=color%20blue%2Bgreen HTTP/1.1\r\nCookie: tag=color%20blue+green\r\nContent-Type: application/json\r\n\r\n" + `{"label":"color\u0020blue+green"}`)
	for _, budget := range []int{0, 1, 0} {
		o := secvec.FieldRankStructure()
		o.MaxBytes = budget
		visits := map[int]bool{}
		o.Visit = func(i int, _ secvec.StructureProjection) {
			if visits[i] {
				t.Fatal("second visit")
			}
			visits[i] = true
		}
		if err = w.SetStructureOptions(o); err != nil {
			t.Fatal(err)
		}
		for _, b := range [][]byte{raw, []byte("GET /?n=1 HTTP/1.1\r\n\r\n"), raw} {
			clear(visits)
			ref, err := d.ScreenInto(b, cfg, nil, &plain)
			if err != nil {
				t.Fatal(err)
			}
			got, err := d.ScreenInto(b, cfg, nil, w)
			if err != nil || !reflect.DeepEqual(ref, got) {
				t.Fatal("detector changed", err)
			}
			var seen []secvec.HTTPFieldRank
			r, err := m.RankSelected(w, func(r secvec.HTTPFieldRank) { seen = append(seen, r) })
			if err != nil || r.Values != len(seen) || len(seen)+r.Identifiers != len(got.Regions.Fields) {
				t.Fatal("field count", r, err)
			}
			for i, a := range seen {
				v := got.Regions.Fields[i]
				if v.Identifier || v.Index != a.Index || v.Location != a.Location || a.Available && !visits[v.Index] {
					t.Fatal("crossed field boundaries", a)
				}
			}
			if bytes.Equal(raw, b) && budget == 0 {
				if !r.Covered() || r.Values != 3 || r.Wire != seen[0] || r.Profile != seen[0] {
					t.Fatalf("wrong tied winner %+v", r)
				}
			} else if r.Covered() || r.SupportsRisk() {
				t.Fatalf("stale or unavailable value %+v", r)
			}
			if !bytes.Equal(raw, b) && (r.Values != 1 || r.Scalars != 1 || !seen[0].Scalar || seen[0].Available) {
				t.Fatalf("scalar confused with a skipped observation %+v", r)
			}
			if bytes.Equal(raw, b) && r.Scalars != 0 {
				t.Fatalf("unexpected fast scalar %+v", r)
			}
			if next, err := m.RankSelected(w, nil); err != nil || next != r || !reflect.DeepEqual(got, ref) {
				t.Fatal("rank modified workspace", err)
			}
		}
	}
}

func TestFieldRankConcurrency(t *testing.T) {
	m, err := secvec.DecodeHTTPFieldRankModel(fieldBundle(fieldForest(128, 41, .5), fieldForest(88, 41, -.5)))
	if err != nil {
		t.Fatal(err)
	}
	d, cfg, _ := screenWorker(t)
	cfg.DisableSparseActive = true
	raw := []byte("GET /?q=one%20two%20three HTTP/1.1\r\n\r\n")
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var w secvec.HTTPRegionWorkspace
			defer w.Close()
			if err := w.SetStructureOptions(secvec.FieldRankStructure()); err != nil {
				t.Error(err)
				return
			}
			for range 8 {
				if _, err := d.ScreenInto(raw, cfg, nil, &w); err != nil {
					t.Error(err)
					return
				}
				if r, err := m.RankSelected(&w, nil); err != nil || !r.Covered() {
					t.Error(r, err)
					return
				}
			}
		}()
	}
	wg.Wait()
}
