//go:build minirehs_regions

package secvec_tests

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

func semanticTeacher(t testing.TB) *secvec.PayloadSemanticRankModel {
	t.Helper()
	body, _ := semanticFixture()
	m, err := secvec.DecodePayloadSemanticRankModel(rankSeal(body))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func semanticHTTPMember(feature uint16, bias, cut float64) []byte {
	b := jointMember(feature, bias, cut)
	copy(b, "SVHSRF01")
	binary.LittleEndian.PutUint16(b[8:], 400)
	return rankSeal(b[:len(b)-sha256.Size])
}

func semanticHTTPBundle(m *secvec.PayloadSemanticRankModel, members ...[]byte) []byte {
	b := binary.LittleEndian.AppendUint32([]byte("SVHSRM01"), uint32(len(members)))
	digest := m.ModelDigest()
	b = append(b, digest[:]...)
	for _, v := range members {
		b = binary.LittleEndian.AppendUint32(b, uint32(len(v)))
		b = append(b, v...)
	}
	return rankSeal(b)
}

func TestHTTPSemanticOnePass(t *testing.T) {
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	_, cfg, base := screenWorker(t)
	m := semanticTeacher(t)
	bundle := func(j uint16) *secvec.HTTPSemanticRankModel {
		// Two votes select the field. A third tree consumes the sequence
		// checked below without changing the median.
		location := semanticHTTPMember(j, 0, 0)
		seq := semanticHTTPMember(103, 0, 0)
		r, e := secvec.DecodeHTTPSemanticRankModel(semanticHTTPBundle(m, location, seq, location), m)
		if e != nil {
			t.Fatal(e)
		}
		return r
	}
	cookie, query := bundle(160), bundle(137)
	o := secvec.PayloadInterpretationOptions()
	o.FieldGrams = true
	if err := base.SetStructureOptions(secvec.HTTPStructureOptions{Mode: secvec.HTTPStructureAll, CookiePercent: true, Track: o}); err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	const sample = "GET /?q=word%20pair HTTP/1.1\r\nHost: test.invalid\r\nCookie: k=%3Cb%3Eblue%3C%2Fb%3E; n=7\r\n\r\n"
	invalid := func(ws *secvec.HTTPSemanticWorkspace, model *secvec.HTTPSemanticRankModel) {
		r, q, err := d.DetectSemanticResultInto([]byte(sample), cfg, nil, ws, secvec.HTTPInputComplete, model)
		if err == nil || !r.Review || r.Coverage.Complete || q != (secvec.HTTPSemanticRanking{}) {
			t.Fatal("invalid parameters")
		}
	}
	invalid(nil, cookie)
	invalid(&w, nil)
	invalid(&w, &secvec.HTTPSemanticRankModel{})
	for _, k := range []int{32, 1, 3} {
		c := cfg
		c.Selection = ragel.RegionSelection{MaxK: k}
		for _, model := range []*secvec.HTTPSemanticRankModel{cookie, query, cookie} {
			for _, s := range []string{sample, "GET /?k=4&k=8 HTTP/1.1\r\n\r\n", shadowExample, "", "GET / HTTP/1.1\r\n\r\n",
				"POST / HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{\"name\":\"a\\u0020b\",\"name\":\"new value\"}",
				"GET /?" + strings.Repeat("k=blue%20sky&", 50) + "q=%2520rain+snow HTTP/1.1\r\n\r\n",
				"GET /?k=%xz HTTP/1.1\r\nCookie: k=%3C; n=7\r\n\r\n", sample} {
				for _, input := range []secvec.HTTPInputState{secvec.HTTPInputComplete, secvec.HTTPInputPartial, secvec.HTTPInputUnknown, 255} {
					raw := []byte(s)
					want, ref := d.DetectResultInto(raw, c, nil, base, input)
					r, q, e := d.DetectSemanticResultInto(raw, c, nil, &w, input, model)
					if (ref != nil) != (e != nil) || !reflect.DeepEqual(r, want) {
						t.Fatalf("native result changed k=%d n=%d state=%d", k, len(raw), input)
					}
					if e != nil {
						if q != (secvec.HTTPSemanticRanking{}) {
							t.Fatal("stale result")
						}
						continue
					}
					if q.Scored+q.Unavailable+q.Scalars != q.Values || q.Values+q.Identifiers != r.Coverage.Selected || q.Best.Available != (q.Scored > 0) {
						t.Fatal("counts", q)
					}
					if input != secvec.HTTPInputComplete && r.Coverage.Complete {
						t.Fatal("unverified input")
					}
					if s == sample && k == 32 {
						if q.Scored < 2 || q.Best.Margin != 1 || (model == cookie && (!q.Best.Hypothesis || q.Best.Location != secvec.LocCookie)) || (model == query && (q.Best.Hypothesis || q.Best.Location != secvec.LocQuery)) {
							t.Fatal("wrong field", q)
						}
					}
					if q.Bound.Available {
						f := r.Evidence.Field
						if f == nil || q.Bound.Index != f.Index || q.Bound.Rank != f.Rank || q.Bound.Location != f.Location || f.Component != "value" {
							t.Fatal("false binding")
						}
					}
					for j, v := range w.Selection().Fields {
						if v.Identifier {
							continue
						}
						p, ok := base.RegionStructure(j)
						slot, retained := w.FieldObservation(j + 1)
						if !retained || slot.Index != v.Index {
							t.Fatal("missing selection", j)
						}
						if slot.Available {
							if !ok || slot.Declared != p.FieldEncoding || !slot.HasTransitions || slot.Syntax != p.DetectionSyntax() || !bytes.Equal(raw, []byte(s)) {
								t.Fatal("observation changed")
							}
							for l, x := range p.Sequence[16:32] {
								if x != slot.Transitions[l] {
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
	r, q, e := d.DetectSemanticResultInto([]byte(sample), cfg, nil, &w, secvec.HTTPInputComplete, cookie)
	if e != nil || !r.Coverage.Complete || !q.Best.Available {
		t.Fatal("reuse after close", q, e)
	}
}

func TestHTTPInterpretationLimits(t *testing.T) {
	teacher := semanticTeacher(t)
	d, err := secvec.DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := secvec.DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	var w secvec.HTTPSemanticWorkspace
	defer w.Close()
	var nilWork *secvec.HTTPSemanticWorkspace
	if nilWork.SetInterpretationLimits(secvec.HTTPInterpretationLimits{}) == nil {
		t.Fatal("nil workspace accepted limits")
	}
	wire := []byte("GET /?q=" + strings.Repeat("%61x%62yz", 76) + " HTTP/1.1\r\n\r\n")
	for _, feature := range []uint16{14, 102, 161, 358} {
		member := semanticHTTPMember(feature, 0, 0)
		model, e := secvec.DecodeHTTPSemanticRankModel(semanticHTTPBundle(teacher, member), teacher)
		if e != nil {
			t.Fatal(e)
		}
		read := func() (secvec.DetectionResult, secvec.HTTPSemanticRanking) {
			t.Helper()
			r, q, e := d.DetectSemanticResultInto(wire, cfg, nil, &w, secvec.HTTPInputComplete, model)
			if e != nil || !r.Coverage.Complete {
				t.Fatal(r.Coverage, e)
			}
			return r, q
		}
		baseline, before := read()
		if before.Unavailable != 1 {
			t.Fatalf("feature %d: expected one incomplete mapping, got %+v", feature, before)
		}
		limits := secvec.HTTPInterpretationLimits{MaxFieldEdits: 128, MaxTokens: 4096}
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
		for _, bad := range []secvec.HTTPInterpretationLimits{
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
		if e = w.SetInterpretationLimits(secvec.HTTPInterpretationLimits{MaxFieldEdits: 128, MaxTokens: 1}); e != nil {
			t.Fatal(e)
		}
		if _, short := read(); short.Unavailable == 0 {
			t.Fatal("token exhaustion left a partly scanned field available")
		}
		if e = w.SetInterpretationLimits(secvec.HTTPInterpretationLimits{}); e != nil {
			t.Fatal(e)
		}
		r, q2 := read()
		if !reflect.DeepEqual(r, baseline) || q2 != before {
			t.Fatal("default limits were not restored")
		}
	}
}
