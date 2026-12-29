//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"sync"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func fieldSeal(data []byte) []byte {
	sum := sha256.Sum256(data)
	return append(data[:len(data):len(data)], sum[:]...)
}

func fieldForest(width uint16, feature byte, bias float64) []byte {
	b := rankFixture(feature)
	magic := "SVFWIR01"
	if width == 88 {
		magic = "SVFLEX01"
	}
	copy(b, magic)
	binary.LittleEndian.PutUint16(b[8:], width)
	binary.LittleEndian.PutUint64(b[12:], math.Float64bits(bias))
	return fieldSeal(b[:len(b)-sha256.Size])
}

func fieldBundle(parts ...[]byte) []byte {
	le := binary.LittleEndian
	b := le.AppendUint32([]byte("SVFRNK01"), uint32(len(parts)/2))
	for _, p := range parts {
		b = le.AppendUint32(b, uint32(len(p)))
		b = append(b, p...)
	}
	return fieldSeal(b)
}

func TestFieldRankFormat(t *testing.T) {
	a, b := fieldForest(128, 127, 0), fieldForest(88, 87, 0)
	valid := fieldBundle(a, b)
	bad := bytes.Clone(a)
	bad[23] ^= 1
	for _, v := range [][]byte{
		nil, a, b, fieldBundle(), fieldBundle(b, a), fieldBundle(a, b, a, b), fieldBundle(a, b, a),
		fieldBundle(bad, b), fieldBundle(a, fieldForest(88, 88, 0)), fieldBundle(fieldForest(127, 1, 0), b),
		fieldBundle(fieldForest(128, 2, math.Inf(1)), b), fieldBundle(a, b, a, b, a, b, a, b, a, b, a, b, a, b),
		valid[1:], valid[:len(valid)-1], fieldSeal(valid[:13]), fieldSeal(valid[:len(valid)-34]),
		fieldSeal(append(bytes.Clone(valid[:12]), 255, 255, 255, 255)),
	} {
		if got, err := secvec.DecodeHTTPFieldRankModel(v); err == nil || got != nil {
			t.Fatal("accepted invalid bundle")
		}
	}
	m, err := secvec.DecodeHTTPFieldRankModel(valid)
	if err != nil {
		t.Fatal(err)
	}
	clear(valid)
	for _, model := range []*secvec.HTTPFieldRankModel{nil, {}, m} {
		if _, err := model.RankSelected(nil, nil); err == nil {
			t.Fatal("accepted missing observations")
		}
	}
	var w secvec.HTTPRegionWorkspace
	defer w.Close()
	for _, mode := range []int{0, 1, 2, 3} {
		opt := secvec.FieldRankStructure()
		switch mode {
		case 0:
			opt.Mode = secvec.HTTPStructureSelected
		case 1:
			opt.Track.IncludeBase64 = false
		case 2:
			opt.CookiePercent = true
		case 3:
			opt.Track.FieldProfile = false
		}
		if err = w.SetStructureOptions(opt); err != nil {
			t.Fatal(err)
		}
		if _, err = m.RankSelected(&w, nil); err == nil {
			t.Fatal("incompatible observer accepted")
		}
	}
	var v secvec.HTTPRegion
	var p secvec.StructureProjection
	if r := m.RankField(&v, &p); r.Available || r.SupportsRisk() {
		t.Fatal("empty input has support")
	}
	for j := 44; j < 48; j++ {
		p.Field[j] = 1
	}
	p.Sequence[92] = 1
	if r := m.RankField(&v, &p); !r.Available || r.WireMargin != -.25 || r.ProfileMargin != -1 || r.SupportsRisk() {
		t.Fatalf("cut offset %+v", r)
	}
}

func TestFieldRankSameFieldMedian(t *testing.T) {
	var parts [][]byte
	for _, b := range [][2]float64{{-3, 1}, {.25, 8}, {8, -3}} {
		parts = append(parts, fieldForest(128, 127, b[0]), fieldForest(88, 87, b[1]))
	}
	m, err := secvec.DecodeHTTPFieldRankModel(fieldBundle(parts...))
	if err != nil {
		t.Fatal(err)
	}
	v := secvec.HTTPRegion{Index: 91, Location: secvec.LocCookie}
	p := secvec.StructureProjection{FieldEncoding: ragel.FieldPercent, FieldErrorAt: -1}
	p.Vector[116] = 1
	for i := 44; i < 48; i++ {
		p.Field[i] = 1
	}
	p.Sequence[92] = 1
	p.Sequence[87] = .5
	v.Vector[87] = .5
	r := m.RankField(&v, &p)
	if !r.Available || r.Limited || !r.Hypothesis || !r.SupportsRisk() || r.WireMargin != 0 || r.ProfileMargin != 0 || r.Index != 91 {
		t.Fatalf("boundary %+v", r)
	}
	p.Sequence[87] = math.Nextafter32(.5, 1)
	p.MapLimited = true
	r = m.RankField(&v, &p)
	if !r.Limited || r.WireMargin != 2 || r.ProfileMargin != 0 {
		t.Fatalf("profile and wire crossed %+v", r)
	}
	p.Field[45] = 0
	if m.RankField(&v, &p).Available {
		t.Fatal("accepted incomplete declared view")
	}
}

func TestFieldRankAlternateSupport(t *testing.T) {
	m, err := secvec.DecodeHTTPFieldRankModel(fieldBundle(fieldForest(128, 0, 0), fieldForest(88, 6, 0)))
	if err != nil {
		t.Fatal(err)
	}
	v := secvec.HTTPRegion{Index: 2, Location: secvec.LocCookie}
	v.Vector[6] = .75
	p := secvec.StructureProjection{FieldEncoding: ragel.FieldPercent, FieldErrorAt: -1}
	p.Vector[116], p.Sequence[92], p.Field[20] = 1, 1, .1
	for i := 44; i < 48; i++ {
		p.Field[i] = 1
	}
	r := m.RankField(&v, &p)
	if !r.Available || r.Limited || !r.Hypothesis || r.ProfileMargin >= 0 || r.WireMargin >= 0 || r.AlternateMargin <= 0 || !r.SupportsRisk() {
		t.Fatalf("lost wire alternative %+v", r)
	}
	p.Vector[116] = 0
	r = m.RankField(&v, &p)
	if !r.Available || r.Hypothesis || r.AlternateMargin != 0 || r.SupportsRisk() {
		t.Fatalf("invented alternative %+v", r)
	}
}

func TestFieldRankProjection(t *testing.T) {
	var p secvec.StructureProjection
	var v secvec.HTTPParamVector
	for i := range v {
		v[i] = float32(i)
	}
	for i := range p.Sequence {
		p.Sequence[i] = float32(100 + i)
	}
	for i := range p.Field {
		p.Field[i] = float32(200 + i)
	}
	p.Field[7], p.Field[8], p.Field[19] = .125, .25, 0
	a, b := p.FieldRankVectors(&v)
	if !reflect.DeepEqual(a[:88], v[:88]) || !reflect.DeepEqual(a[88:104], p.Sequence[16:32]) || !reflect.DeepEqual(a[104:120], p.Sequence[48:64]) || !reflect.DeepEqual(a[120:], p.Sequence[80:88]) {
		t.Fatal("wire layout")
	}
	if !reflect.DeepEqual(b[40:60], p.Field[24:44]) || !reflect.DeepEqual(b[6:17], []float32{220, .9375, 200, 201, 10, 203, 209, 1, 217, 1, 1}) {
		t.Fatal("profile layout")
	}
	for i, x := range b {
		if (i < 6 || i >= 17 && i < 40 || i >= 60) && x != v[i] {
			t.Fatalf("lost lexical coordinate %d", i)
		}
	}
}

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
