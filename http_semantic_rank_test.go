//go:build minirehs_regions

package secvec

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func semanticTeacher(t testing.TB) *PayloadSemanticRankModel {
	t.Helper()
	body, _ := semanticFixture()
	m, err := DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	return m
}
func semanticHTTPMember(feature uint16, bias, cut float64) []byte {
	b := jointMember(feature, bias, cut)
	copy(b, "SVHSRF01")
	binary.LittleEndian.PutUint16(b[8:], uint16(len(httpSemanticVector{})))
	return rankSeal(b[:len(b)-sha256.Size])
}
func semanticHTTPBundle(m *PayloadSemanticRankModel, members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVHSRM01"), uint32(len(members)))
	b = append(b, m.digest[:]...)
	for _, v := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return rankSeal(b)
}

func TestHTTPSemanticBinding(t *testing.T) {
	m := semanticTeacher(t)
	for _, j := range []uint16{0, 87, 88, 103, 104, 135, 136, 160, 161, 190, 191, 254, 255, 256, 318, 319, 357, 358, 392} {
		b := semanticHTTPBundle(m, semanticHTTPMember(j, 2, 0), semanticHTTPMember(j, -2, 0), semanticHTTPMember(j, 0, 0))
		a, err := DecodeHTTPSemanticRankModel(b, m)
		if err != nil {
			t.Fatal(err)
		}
		clear(b)
		var x httpSemanticVector
		x[j] = .5
		if a.score(&x) != -1 {
			t.Fatal("tie", j)
		}
		x[j] = math.Nextafter32(.5, 1)
		if a.score(&x) != 1 {
			t.Fatal("split", j)
		}
	}
	member := semanticHTTPMember(1, 0, 0)
	valid := semanticHTTPBundle(m, member)
	other := *m
	other.digest[0] ^= 1
	for _, teacher := range []*PayloadSemanticRankModel{nil, {}, &other} {
		if a, e := DecodeHTTPSemanticRankModel(valid, teacher); a != nil || e == nil {
			t.Fatal("wrong teacher")
		}
	}
	damaged := bytes.Clone(member)
	damaged[40] ^= 2
	for i, b := range [][]byte{
		nil, valid[:30], member, rankSeal(bytes.Clone(valid[:26])), rankSeal(append(bytes.Clone(valid[:len(valid)-32]), 0)),
		semanticHTTPBundle(m), semanticHTTPBundle(m, member, member), semanticHTTPBundle(m, damaged), semanticHTTPBundle(m, jointMember(4, 0, 0)),
		semanticHTTPBundle(m, semanticHTTPMember(393, 0, 0)), semanticHTTPBundle(m, semanticHTTPMember(399, 0, 0)),
		semanticHTTPBundle(m, semanticHTTPMember(0, math.NaN(), 0)), semanticHTTPBundle(m, semanticHTTPMember(1, 0, .25)),
	} {
		if a, e := DecodeHTTPSemanticRankModel(b, m); a != nil || e == nil {
			t.Fatal("accepted bad model", i)
		}
	}
}

func TestHTTPSemanticOnePass(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, base := screenWorker(t)
	m := semanticTeacher(t)
	bundle := func(j uint16) *HTTPSemanticRankModel {
		// Two votes select the field. A third tree consumes the sequence
		// checked below without changing the median.
		location := semanticHTTPMember(j, 0, 0)
		seq := semanticHTTPMember(103, 0, 0)
		r, e := DecodeHTTPSemanticRankModel(semanticHTTPBundle(m, location, seq, location), m)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	cookie, query := bundle(160), bundle(137)
	o := PayloadInterpretationOptions()
	o.FieldGrams = true
	if err := base.SetStructureOptions(HTTPStructureOptions{Mode: HTTPStructureAll, CookiePercent: true, Track: o}); err != nil {
		t.Fatal(err)
	}
	var w HTTPSemanticWorkspace
	defer w.Close()
	const sample = "GET /?q=word%20pair HTTP/1.1\r\nHost: test.invalid\r\nCookie: k=%3Cb%3Eblue%3C%2Fb%3E; n=7\r\n\r\n"
	invalid := func(ws *HTTPSemanticWorkspace, model *HTTPSemanticRankModel) {
		r, q, err := d.DetectSemanticResultInto([]byte(sample), cfg, nil, ws, HTTPInputComplete, model)
		if err == nil || !r.Review || r.Coverage.Complete || q != (HTTPSemanticRanking{}) {
			t.Fatal("invalid parameters")
		}
	}
	invalid(nil, cookie)
	invalid(&w, nil)
	invalid(&w, &HTTPSemanticRankModel{})
	for _, k := range []int{32, 1, 3} {
		c := cfg
		c.Selection = ragel.RegionSelection{MaxK: k}
		for _, model := range []*HTTPSemanticRankModel{cookie, query, cookie} {
			for _, s := range []string{sample, "GET /?k=4&k=8 HTTP/1.1\r\n\r\n", shadowExample, "", "GET / HTTP/1.1\r\n\r\n",
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"name\":\"a\\u0020b\",\"name\":\"new value\"}",
				"GET /?" + strings.Repeat("k=blue%20sky&", 50) + "q=%2520rain+snow HTTP/1.1\r\n\r\n",
				"GET /?k=%xz HTTP/1.1\r\nCookie: k=%3C; n=7\r\n\r\n", sample} {
				for _, input := range []HTTPInputState{HTTPInputComplete, HTTPInputPartial, HTTPInputUnknown, 255} {
					raw := []byte(s)
					want, ref := d.DetectResultInto(raw, c, nil, base, input)
					r, q, e := d.DetectSemanticResultInto(raw, c, nil, &w, input, model)
					if (ref != nil) != (e != nil) || !reflect.DeepEqual(r, want) {
						t.Fatalf("native result changed k=%d n=%d state=%d", k, len(raw), input)
					}
					if e != nil {
						if q != (HTTPSemanticRanking{}) {
							t.Fatal("stale result")
						}
						continue
					}
					if q.Scored+q.Unavailable+q.Scalars != q.Values || q.Values+q.Identifiers != r.Coverage.Selected || q.Best.Available != (q.Scored > 0) {
						t.Fatal("counts", q)
					}
					if input != HTTPInputComplete && r.Coverage.Complete {
						t.Fatal("unverified input")
					}
					if s == sample && k == 32 {
						if q.Scored < 2 || q.Best.Margin != 1 || (model == cookie && (!q.Best.Hypothesis || q.Best.Location != LocCookie)) || (model == query && (q.Best.Hypothesis || q.Best.Location != LocQuery)) {
							t.Fatal("wrong field", q)
						}
					}
					if q.Bound.Available {
						f := r.Evidence.Field
						if f == nil || q.Bound.Index != f.Index || q.Bound.Rank != f.Rank || q.Bound.Location != f.Location || f.Component != "value" {
							t.Fatal("false binding")
						}
					}
					for j, v := range w.work.out {
						if v.Identifier {
							continue
						}
						p, ok := base.RegionStructure(j)
						slot := w.state.slots[w.work.top.Finish()[j].Slot]
						if slot.available {
							if !ok || slot.declared != p.FieldEncoding || slot.syntax.value != detectionSyntax(&p) || !bytes.Equal(raw, []byte(s)) {
								t.Fatal("observation changed")
							}
							for l, x := range p.Sequence[16:32] {
								if x != slot.vector[88+l] {
									t.Fatal("transition", l)
								}
							}
						}
					}
				}
			}
		}
	}
	if e := w.Close(); e != nil {
		t.Fatal(e)
	}
	r, q, e := d.DetectSemanticResultInto([]byte(sample), cfg, nil, &w, HTTPInputComplete, cookie)
	if e != nil || !r.Coverage.Complete || !q.Best.Available {
		t.Fatal("reuse after close", q, e)
	}
}

func TestHTTPSemanticScalarCoverage(t *testing.T) {
	var w HTTPRegionWorkspace
	var q httpSemanticState
	w.views.fields = make([]httpFieldMeta, 1)
	a := &w.views.fields[0]
	a.fastScalar = true
	for _, flag := range []*bool{&a.broken, &a.truncated, &a.unfolded, &a.conflict, &a.noTrack, &a.overflow} {
		q.capture(&w, 0, 0, false)
		if !q.slots[0].scalar || q.slots[0].available {
			t.Fatal("lost scalar")
		}
		*flag = true
		q.capture(&w, 0, 0, false)
		if q.slots[0].scalar || q.slots[0].available {
			t.Fatal("missing value marked scalar")
		}
		*flag = false
	}
}

func TestHTTPSemanticProjectionParity(t *testing.T) {
	teacher := semanticTeacher(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var fast, full HTTPSemanticWorkspace
	defer fast.Close()
	defer full.Close()
	for _, tc := range []struct {
		splits [3]uint16
		want   httpSemanticProjection
	}{
		{[3]uint16{87, 0, 23}, httpProjectionWire},
		{[3]uint16{87, 88, 103}, httpNeedsSequence},
		{[3]uint16{87, 104, 160}, httpNeedsContext},
		{[3]uint16{191, 318, 357}, httpNeedsContext},
		{[3]uint16{87, 160, 88}, httpNeedsSequence | httpNeedsContext},
		{[3]uint16{161, 190, 0}, httpProjectionLocal},
		{[3]uint16{0, 104, 161}, httpProjectionLocal | httpNeedsContext},
		{[3]uint16{0, 161, 191}, httpProjectionLocal | httpNeedsContext},
		{[3]uint16{0, 100, 358}, httpProjectionFull},
		{[3]uint16{392, 0, 87}, httpProjectionFull},
		{[3]uint16{161, 87, 190}, httpProjectionLocal},
		{[3]uint16{88, 136, 104}, httpNeedsSequence | httpNeedsContext},
		{[3]uint16{0, 319, 88}, httpNeedsSequence | httpNeedsContext},
		{[3]uint16{104, 140, 357}, httpNeedsContext},
		{[3]uint16{17, 83, 42}, httpProjectionWire},
	} {
		var members [][]byte
		for _, i := range tc.splits {
			members = append(members, semanticHTTPMember(i, 0, 0))
		}
		m, e := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, members...), teacher)
		if e != nil || m.projection != tc.want {
			t.Fatalf("projection for %v: %v %v", tc.splits, m, e)
		}
		ref := *m
		ref.projection = httpProjectionFull
		var scored, missing int
		for _, k := range []int{1, 32, 3} {
			cfg.Selection = ragel.RegionSelection{MaxK: k}
			for _, raw := range []string{
				"GET /?a=1&k=blue%2520sky&j=short+name HTTP/1.1\r\nCookie: note=a%20b; n=9\r\n\r\n",
				"GET /?text=%xz&ok=some+text HTTP/1.1\r\nCookie: c=20%\r\n\r\n",
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"key\":\"a\\u0020b\",\"count\":10}",
				"GET /?" + strings.Repeat("k=test&", 40) + "v=example%20word HTTP/1.1\r\n\r\n",
				shadowExample,
			} {
				for _, state := range []HTTPInputState{HTTPInputComplete, HTTPInputPartial} {
					v, q, e := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &fast, state, m)
					w, r, f := d.DetectSemanticResultInto([]byte(raw), cfg, nil, &full, state, &ref)
					if e != nil || f != nil || q != r || !reflect.DeepEqual(v, w) {
						t.Fatalf("splits %v k=%d state=%d: %v %v %v %v", tc.splits, k, state, q, r, e, f)
					}
					scored += q.Scored
					missing += q.Unavailable
					o := fast.work.structure.options.Track
					if o.Languages != ragel.SyntaxAll || o.FieldAlternatives != ragel.AllFieldEncodings {
						t.Fatal("changed interpretation coverage")
					}
					teacherInput := tc.want&httpNeedsTeacher != 0
					if o.FieldGrams != teacherInput || o.Sequence != (tc.want&httpNeedsSequence != 0) ||
						o.MarkupRelations != teacherInput || o.SQLRelations != teacherInput ||
						o.JavaScriptRelations != teacherInput || o.Footprint != (teacherInput && teacher.grid) {
						t.Fatal("stale projection options", tc.want, o)
					}
					for j, region := range fast.work.out {
						if region.Identifier {
							continue
						}
						index := fast.work.top.Finish()[j].Slot
						partial := fast.state.slots[index]
						all := full.state.slots[full.work.top.Finish()[j].Slot]
						if partial.available != all.available || partial.scalar != all.scalar {
							t.Fatal("changed field eligibility", j)
						}
						if partial.available && tc.want != httpProjectionWire {
							for i := uint16(0); i < httpSemanticFeatures; i++ {
								if httpProjectionFor(i)&^tc.want == 0 && partial.vector[i] != all.vector[i] {
									t.Fatalf("field %d projection %d coordinate %d differs", j, tc.want, i)
								}
							}
						}
					}
					if !teacherInput && tc.splits[0] == 87 {
						for _, slot := range fast.state.slots {
							if slot.parts != ([len(payloadReadings{})]*httpSemanticPart{}) {
								t.Fatal("inference allocated an unused teacher input")
							}
						}
					}
				}
			}
		}
		if scored == 0 || missing == 0 {
			t.Fatalf("insufficient coverage: %d %d", scored, missing)
		}
	}
}

func TestHTTPInterpretationLimits(t *testing.T) {
	teacher := semanticTeacher(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w HTTPSemanticWorkspace
	defer w.Close()
	var nilWork *HTTPSemanticWorkspace
	if nilWork.SetInterpretationLimits(HTTPInterpretationLimits{}) == nil {
		t.Fatal("nil workspace accepted limits")
	}
	wire := []byte("GET /?q=" + strings.Repeat("%61x%62yz", 76) + " HTTP/1.1\r\n\r\n")
	for _, feature := range []uint16{14, 102, 161, 358} {
		member := semanticHTTPMember(feature, 0, 0)
		model, e := DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, member), teacher)
		if e != nil {
			t.Fatal(e)
		}
		read := func() (DetectionResult, HTTPSemanticRanking) {
			t.Helper()
			r, q, e := d.DetectSemanticResultInto(wire, cfg, nil, &w, HTTPInputComplete, model)
			if e != nil || !r.Coverage.Complete {
				t.Fatal(r.Coverage, e)
			}
			return r, q
		}
		baseline, before := read()
		if before.Unavailable != 1 {
			t.Fatalf("feature %d: expected one incomplete mapping, got %+v", feature, before)
		}
		limits := HTTPInterpretationLimits{MaxFieldEdits: 128, MaxTokens: 4096}
		if e = w.SetInterpretationLimits(limits); e != nil {
			t.Fatal(e)
		}
		after, q := read()
		if q.Scored != before.Scored+1 || q.Unavailable != 0 || !q.Best.Available {
			t.Fatal(feature, q)
		}
		if !reflect.DeepEqual(baseline, after) {
			t.Fatal("native result changed for a neutral value")
		}
		for _, bad := range []HTTPInterpretationLimits{
			{MaxTokens: -1}, {MaxTokens: ragel.MaxSyntaxTokens + 1},
			{MaxFieldEdits: -1}, {MaxFieldEdits: ragel.MaxFieldEditRuns + 1},
		} {
			if w.SetInterpretationLimits(bad) == nil {
				t.Fatal("invalid limits accepted", bad)
			}
			r, q2 := read()
			if !reflect.DeepEqual(r, after) || q2 != q {
				t.Fatal("failed update changed later observations")
			}
		}
		if e = w.SetInterpretationLimits(HTTPInterpretationLimits{MaxFieldEdits: 128, MaxTokens: 1}); e != nil {
			t.Fatal(e)
		}
		if _, short := read(); short.Unavailable == 0 {
			t.Fatal("token exhaustion left a partly scanned field available")
		}
		if e = w.SetInterpretationLimits(HTTPInterpretationLimits{}); e != nil {
			t.Fatal(e)
		}
		r, q2 := read()
		if !reflect.DeepEqual(r, baseline) || q2 != before {
			t.Fatal("default limits were not restored")
		}
	}
}
