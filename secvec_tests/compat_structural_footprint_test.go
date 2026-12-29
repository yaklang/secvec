package secvec_tests

import (
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func TestFootprintProjection(t *testing.T) {
	names := make(map[string]bool)
	for _, name := range secvec.FootprintFeatureNames() {
		if name == "" || names[name] {
			t.Fatal("invalid coordinate", name)
		}
		names[name] = true
	}
	for _, build := range []func() (*secvec.Model, error){secvec.DefaultPayloadModel64, secvec.DefaultPayloadModel} {
		m, err := build()
		if err != nil {
			t.Fatal(err)
		}
		const sql = "select title from books where id = 1"
		inputs := []string{"1", "40%2", sql, url.QueryEscape(sql), strings.Repeat("i = f(n) + 1; ", 70), `{"title":"café"}`}
		var plain [32]float32
		for _, b := range inputs {
			var original, extended secvec.StructureProjection
			opts := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldForm, Sequence: true, InnerLanguages: ragel.SyntaxAll, IncludeBase64: true}
			x, err := m.DetectPayloadWithStructure([]byte(b), opts, func(p secvec.PayloadStructure) { original = p.Structure })
			if err != nil || original.Footprint != (secvec.FootprintVector{}) {
				t.Fatal("default", err)
			}
			opts.Footprint = true
			y, err := m.DetectPayloadWithStructure([]byte(b), opts, func(p secvec.PayloadStructure) { extended = p.Structure })
			if err != nil || !reflect.DeepEqual(x, y) {
				t.Fatal("decision drift", err)
			}
			f := extended.Footprint
			extended.Footprint = secvec.FootprintVector{}
			if extended != original {
				t.Fatal("legacy projection drift")
			}
			for j, q := range f {
				if !(q >= 0 && q <= 1) {
					t.Fatal(j, q)
				}
			}
			for k, track := range extended.Tracks {
				if (f[k*32] > 0) != track.Present {
					t.Fatal("track mismatch", k)
				}
				if k != int(secvec.StructureRaw) && (f[128+16*(k-1)] > 0) != track.Present {
					t.Fatal("alignment mismatch", k)
				}
			}
			switch b {
			case sql:
				copy(plain[:], f[:32])
				if f[128] != 1 || f[129] != 1 || f[132] != 1 || f[138] != 0 || f[139] != 0 || f[140] != 1 || f[141] != 1 {
					t.Fatal("identity projection", f[128:144])
				}
				if plain[16] == 0 || plain[31] == 0 || plain[1] != 0 {
					t.Fatal("missing completed relation", plain)
				}
			case url.QueryEscape(sql):
				if !reflect.DeepEqual(f[32:64], plain[:]) {
					t.Fatal("field track changed semantics")
				}
			}
		}
	}
}

func TestMappedFootprintAvailability(t *testing.T) {
	m, err := secvec.DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	var v secvec.FootprintVector
	o := ragel.SyntaxOptions{Languages: ragel.SyntaxAll, Field: ragel.FieldPercent, Footprint: true, MaxBytes: 4}
	var limited bool
	_, err = m.DetectPayloadWithStructure([]byte("%41%42%43"), o, func(p secvec.PayloadStructure) {
		v, limited = p.Structure.Footprint, p.Structure.Limited()
	})
	if err != nil {
		t.Fatal(err)
	}
	// One decoded letter was observed. Its complete mapping does not
	// certify a complete input scan. The fourth source byte is pending.
	if !limited || v[128] != 1 || v[129] != 1 || v[130] != .75 || v[131] != 1 {
		t.Fatal("prefix projection", limited, v[128:144])
	}
	o.MaxBytes = 0
	// Irregular edit gaps exhaust the map after the first 320 of 400
	// field bytes. These correspond to the first 576 of 720 raw bytes.
	var mapLimited bool
	_, err = m.DetectPayloadWithStructure([]byte(strings.Repeat("%41x%42xx", 80)), o, func(p secvec.PayloadStructure) {
		v, mapLimited = p.Structure.Footprint, p.Structure.MapLimited
	})
	if err != nil || !mapLimited || v[129] != .8 || v[130] != .8 || v[131] != 0 {
		t.Fatal("partial projection", mapLimited, v[128:144], err)
	}
	o.Field = ragel.FieldPercentBase64
	_, err = m.DetectPayloadWithStructure([]byte("Zg=="), o, func(p secvec.PayloadStructure) { v = p.Structure.Footprint })
	if err != nil || v[129] != 1 || v[130] != .5 || v[131] != 1 {
		t.Fatal("padding counted as semantic support", v[128:144], err)
	}
}

func TestFootprintMass(t *testing.T) {
	p := ragel.SyntaxFootprint{Extent: 6, Tokens: 0x3f, Keywords: 0x05, Values: 0x30, Punctuation: 0x18,
		ByLanguage: [7]uint64{0x07, 0x0c, 0x20}, Calls: 0x07, Names: 0x18, Recovery: 0x10}
	projection, ok := secvec.ProjectInterpretation(ragel.FieldView{Summary: &ragel.SyntaxSummary{}, Profile: &ragel.FieldProfile{}, Footprint: &p})
	if !ok {
		t.Fatal("footprint projection")
	}
	v := projection.Vector[352:]
	// Five occupied bytes, one shared by two grammars. Two relation
	// runs separated by one byte. Only one of two separators is in a value.
	if v[23] != .2 || v[24] != float32(5)/6 || v[25] != .5 || v[26] != 1 || v[27] != 0 || v[28] != 0 || v[29] != 0 || v[30] != .5 || v[31] != float32(5)/6 {
		t.Fatal(v)
	}
}
