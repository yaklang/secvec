//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	decision "github.com/yaklang/secvec/internal/fielddecision"
)

// The two ordinary names are inert data. Exercise the same program and
// typed output that serve Cookie slots without providing a raw visitor.
func TestCookieRecordOutput(t *testing.T) {
	eng := getRulesEngine()
	plan, err := eng.prog.CompileRegionPlan(ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true, SkipLegacyMaterialize: true})
	if err != nil {
		t.Fatal(err)
	}
	r, err := eng.prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	type example struct {
		src          string
		role         ragel.Role
		raw, decoded decision.RecordVerdict
	}
	const none = decision.NoRecord
	const pair = decision.HessianContainer
	const unknown = decision.Unobserved
	samples := []example{
		{"  HESSIAN 1.0 java.util.HashMap  ", cookieValueRole, pair, unknown},
		{"Hessian 1.0 java.util.Hash", cookiePairRole, none, unknown},
		{"he%73sian 1.0 java.util.HashMap", cookieFragmentRole, none, pair},
		{"Hessian 1.0", cookieValueRole, none, unknown},
		{"java.util.HashMap", cookieNameRole, none, unknown},
		{"  HESSIAN 1.0 java.util.HashMap  ", cookiePairRole, pair, unknown},
		{"a", cookieValueRole, unknown, unknown},
		{strings.Repeat("k", maxProofBytes+1), cookieValueRole, unknown, unknown},
	}
	for _, share := range []bool{true, false} {
		var o cookieRecordOutput
		count := 0
		if err := r.BeginPlan(0, plan, ragel.RegionLimits{}, func(int, []byte, *ragel.Scratch) { t.Fatal("exclusive output used the byte visitor") }); err != nil {
			t.Fatal(err)
		}
		err = r.SelectOutputs(func(f ragel.RegionOutput) {
			o.receive(f)
			i := f.Index()
			if i != count {
				t.Fatalf("field order %d after %d", i, count)
			}
			s := samples[i%len(samples)]
			at := i * (maxProofBytes + 8)
			if !o.ready || o.index != i || o.role != s.role || o.wire.Start != at || o.wire.End != at+len(s.src) {
				t.Fatalf("identity %d %+v", i, o)
			}
			if o.records[0].verdict != s.raw || o.records[1].verdict != s.decoded {
				t.Fatalf("views %d %+v", i, o.records)
			}
			count++
		})
		if err != nil {
			t.Fatal(err)
		}
		if share {
			r.ReuseEqualRegions()
		} else {
			r.EnableArena()
		}
		for i := 0; i < 6*len(samples); i++ {
			s := samples[i%len(samples)]
			if err := r.OutputNext(ragel.RegionIdentity{Role: s.role, RawStart: i * (maxProofBytes + 8)}, true); err != nil {
				t.Fatal(err)
			}
			if ok, err := r.Push(i, []byte(s.src)); !ok || err != nil {
				t.Fatalf("push %d %v", i, err)
			}
		}
		if _, err := r.Finish(); err != nil || count != len(samples)*6 {
			t.Fatalf("finish %d %v", count, err)
		}
	}
}

func TestCookieRecordRole(t *testing.T) {
	for _, s := range []struct {
		m    httpFieldMeta
		role ragel.Role
	}{
		{httpFieldMeta{identifier: true}, cookieNameRole},
		{httpFieldMeta{component: httpNameOnly}, cookieNameRole},
		{httpFieldMeta{component: httpPair}, cookiePairRole},
		{httpFieldMeta{cookieFragment: true}, cookieFragmentRole},
		{httpFieldMeta{component: httpValueOnly}, cookieValueRole},
	} {
		if got := cookieOutputRole(&s.m); got != s.role {
			t.Fatalf("got %d want %d", got, s.role)
		}
	}
}

func TestCookieRecordLayerOwnership(t *testing.T) {
	const positive = "  Hessian%201.0%20java.util.HashMap%20"
	const negative = "  Hessian%201.0%20java.util.HashTab%20"
	var w HTTPRegionWorkspace
	defer w.releaseInput()
	var m [6]httpFieldMeta
	for index, tc := range []struct {
		src  string
		want decision.RecordVerdict
	}{
		{positive, decision.HessianContainer}, {negative, decision.NoRecord},
		{positive, decision.HessianContainer}, {negative, decision.NoRecord},
		{"red%00%2Bblue", decision.NoRecord}, {"hello+apple%2Bblue", decision.NoRecord},
	} {
		b := []byte(tc.src)
		switch index {
		case 0, 1:
			w.projectAdmission(&m[index], index, b, true, cookieRecordText)
		case 2, 3:
			w.admissionPercent(&m[index], index, b)
		}
		v := w.fieldViews(&m[index])
		v.records = &w.cookieOutput.records
		for _, form := range []bool{false, true, false} {
			var f literalEvidence
			text, mask, ok := v.percent(b, nil, nil, form, false)
			if !ok {
				t.Fatalf("missing spelling %d", index)
			}
			v.attachLayerRecord(&f, nil, text, &mask, form)
			if f.record == nil || f.record.verdict != tc.want || f.record.width != len(trimScalar(text)) {
				t.Fatalf("facts for %d %t %+v", index, form, f.record)
			}
			var again literalEvidence
			v.attachLayerRecord(&again, nil, text, &mask, form)
			if again.record != f.record {
				t.Fatal("recomputed owner")
			}
			for _, wrong := range [][]byte{text[1:], append([]byte(nil), text...)} {
				var foreign literalEvidence
				v.attachLayerRecord(&foreign, nil, wrong, &mask, form)
				if foreign.record != nil {
					t.Fatal("foreign layer")
				}
			}
		}
	}
}
