//go:build minirehs_regions

package secvec

import (
	"bytes"
	"fmt"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/plans"
	"math"
	"math/rand"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func memberTestFrame(value string) []byte {
	return []byte("GET /prefs?store=home HTTP/1.1\r\nHost: example.invalid\r\nCookie: theme=blue; lonely; theme=" + value + "; tail=green\r\n\r\n")
}
func memberTestCases() []string {
	fields := []string{"", "[]", "blue", "blue%20sky", "a=10", "%3Btail%3Dover", "%7B%22color%22%3A%22green%22%7D", "%7B%22count%22%3A29%7D", "%257B%2522x%2522%253A42%257D", "%22light%22", "%2", "%7B%2", "%2Z%3D", "a%20b%", "R+9", "\xffx", "\"a=b\"", "alpha%7Cbeta%7Cdn9cb3B0aW9ucw%3D%3D", "a%7Eb%7Ec", "GA1.2.123456789.1700000000", "0123456789abcdef~abcd1234abcd1234==", "GA1.2.123456789.170000000x", "color%3Dblue%26size%3DL"}
	for _, n := range []int{2047, 2048, 2049, 4095, 4096, 4097} {
		fields = append(fields, strings.Repeat("xY", n/2-2)+strings.Repeat("Q", 1+n%2)+"%32")
	}
	return fields
}

type memberSignature struct {
	bits                   [128]uint32
	id                     ragel.FlowIdentity
	span                   [2]int
	status, raw, transform ragel.GrammarStatus
	state                  FieldState
	view                   ragel.GrammarView
	complete, hasItem      bool
	known                  [2]uint64
	item                   ragel.ListEvent
}

func committedMember(r *FieldResult) (z memberSignature) {
	f := r.liveFacts()
	z.id, z.span, z.state, z.view = r.Identity, [2]int{f.RawStart, f.RawEnd}, r.State, r.View
	z.status, z.raw, z.transform = f.Status, f.Raw.Status, f.Derived.Transform
	z.hasItem, z.item = r.HasItem, r.Item
	v, ok := r.Vector()
	z.complete = ok
	for i, x := range v {
		z.bits[i] = math.Float32bits(x)
		// The standalone producer owns 0..59 and 64..87. The
		// context owner contributes a neutral projection for this contract.
		// Verify all 128 bits and the physical ownership mask separately.
		if r.State == FieldConstant && (i < 60 || i >= 64 && i < 88) || r.Projection.Has(i) {
			z.known[i>>6] |= 1 << (i & 63)
		}
	}
	return
}

func TestCommittedCookieValueContract(t *testing.T) {
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := DefaultHTTPScreenConfig()
	if err != nil {
		t.Fatal(err)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	var s FieldSession
	for i, value := range memberTestCases() {
		t.Run(fmt.Sprintf("%02d-%d", i, len(value)), func(t *testing.T) {
			raw := memberTestFrame(value)
			at := bytes.Index(raw, []byte("lonely; theme=")) + len("lonely; theme=")
			// This call has no diagnostic hooks. A subsequent comparison also checks
			// an observed request on the same workspace.
			expected, err := d.DetectInto(raw, cfg, nil, w)
			if err != nil {
				t.Fatal(err)
			}
			hits := append([]HTTPRegion(nil), expected.Regions.Fields...)
			if expected.Regions.Stats.InputFields == 0 {
				t.Fatal("detector did not commit any input")
			}
			var first memberSignature
			for mode := 0; mode < 4; mode++ {
				for chunk := 0; chunk < 3; chunk++ {
					count := 0
					var z memberSignature
					observe := func(r *FieldResult) {
						if r.Identity.Part == plans.FlowCookieValue && r.liveFacts().RawStart == at {
							count++
							z = committedMember(r)
						}
					}
					if mode&1 == 0 {
						err = s.resetHTTPPtr(plans.FlowRequest, 0, observe)
					} else {
						err = s.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) { observe(&r) })
					}
					if err != nil {
						t.Fatal(err)
					}
					if mode >= 2 {
						if err = s.ObserveActions(func(FieldActionFacts) {}); err != nil {
							t.Fatal(err)
						}
					}
					rng := rand.New(rand.NewSource(int64(i + 337)))
					for used := 0; used < len(raw); {
						n := len(raw) - used
						if chunk == 1 {
							n = 1
						} else if chunk == 2 {
							n = min(n, 1+rng.Intn(17))
						}
						consumed, e := s.Feed(raw[used:used+n], used+n == len(raw))
						if e != nil || consumed != n {
							t.Fatalf("feed %d/%d @%d = %d %v", mode, chunk, used, consumed, e)
						}
						used += n
					}
					if count != 1 || z.span != [2]int{at, at + len(value)} || !z.hasItem {
						t.Fatalf("identity %d/%d count=%d span=%v want=%d+%d", mode, chunk, count, z.span, at, len(value))
					}
					if len(value) > 0 && (!z.complete || z.known != [2]uint64{1<<60 - 1, 1<<24 - 1}) {
						t.Fatalf("incomplete %d/%d state=%d mask=%x transform=%v", mode, chunk, z.state, z.known, z.transform)
					}
					for j, bits := range z.bits {
						if z.known[j>>6]&(1<<(j&63)) == 0 && bits != 0 {
							t.Fatalf("unowned nonzero d%d", j)
						}
					}
					if _, e := url.PathUnescape(value); e != nil && (z.transform == 0 || z.view != ragel.RawView || z.raw != 0) {
						t.Fatalf("raw recovery lost %d/%d raw=%v transform=%v view=%d", mode, chunk, z.raw, z.transform, z.view)
					}
					if mode == 0 && chunk == 0 {
						first = z
					} else if !reflect.DeepEqual(first, z) {
						for j := range z.bits {
							if z.bits[j] != first.bits[j] {
								t.Fatalf("column %d/%d d%d %08x vs %08x", mode, chunk, j, z.bits[j], first.bits[j])
							}
						}
						t.Fatalf("identity/coverage %d/%d state=%d/%d view=%d/%d status=%v/%v item=%v mask=%v", mode, chunk, first.state, z.state, first.view, z.view, first.status, z.status, reflect.DeepEqual(first.item, z.item), first.known == z.known)
					}
				}
			}
			actual, e := d.DetectInto(raw, cfg, nil, w)
			if e != nil || actual.Alert != expected.Alert || !reflect.DeepEqual(hits, actual.Regions.Fields) {
				t.Fatal("repeat changed selection or verdict", e)
			}
		})
	}
}

// A failed transform cannot validate a proper prefix of another spelling.
// The independent single-field plan consumes the physical spelling directly.
func TestCommittedCookieFailedDecodeMatchesSource(t *testing.T) {
	var s FieldSession
	for _, n := range []int{0, 1, 2, 15, 16, 31, 63, 64, 65, 127, 128, 255, 256, 511, 1024, 2047, 2048, 2049, 4095, 4096, 4097, 8191, 8192} {
		for _, mid := range []string{"", "%20", "%41%42%43"} {
			value := strings.Repeat("Ab4", n/3) + strings.Repeat("y", n%3) + mid + "%2"
			raw := memberTestFrame(value)
			want := EmbedPayload2x([]byte(value))
			for _, split := range []int{1, len(raw)} {
				at := bytes.Index(raw, []byte("lonely; theme=")) + len("lonely; theme=")
				count := 0
				err := s.resetHTTPPtr(plans.FlowRequest, 0, func(r *FieldResult) {
					f := r.liveFacts()
					if r.Identity.Part != plans.FlowCookieValue || f.RawStart != at {
						return
					}
					count++
					v, ok := r.Vector()
					if !ok || r.View != ragel.RawView || f.Derived.Transform&ragel.Recovered == 0 {
						t.Errorf("n=%d mid=%d step=%d state=%d status=%d transform=%d", n, len(mid), split, r.State, f.Status, f.Derived.Transform)
						return
					}
					for j := range v {
						if math.Float32bits(v[j]) != math.Float32bits(want[j]) {
							t.Errorf("n=%d mid=%d step=%d d%d bits=%08x want=%08x", n, len(mid), split, j, math.Float32bits(v[j]), math.Float32bits(want[j]))
							break
						}
					}
				})
				if err != nil {
					t.Fatal(err)
				}
				for i := 0; i < len(raw); i += split {
					end := min(i+split, len(raw))
					if _, e := s.Feed(raw[i:end], end == len(raw)); e != nil {
						t.Fatal(e)
					}
				}
				if count != 1 {
					t.Fatalf("commits=%d", count)
				}
			}
		}
	}
}

func TestCommittedFieldGapsDoNotScore(t *testing.T) {
	for _, part := range []ragel.FlowPart{plans.FlowCookieValue, plans.FlowFormValue, plans.FlowJSONString, plans.FlowQueryValue} {
		for _, span := range [][2]int{{0, 1}, {-1, 1}, {1, 4}, {4, 5}, {2, 1}} {
			w := new(HTTPRegionWorkspace)
			w.emitReq = []byte("123")
			w.frame.batch.init()
			var ranked int
			w.onRankCommit = func(rankCommit) { ranked++ }
			var f FieldResult
			f.Identity.Part = part
			f.Facts.RawStart, f.Facts.RawEnd = span[0], span[1]
			f.State = FieldPartial
			f.Projection.Vector[0] = 1
			w.emitHTTPRegionField(&f)
			if ranked != 0 || len(w.frame.batch.slots) != 0 || !w.frame.batch.stats.Incomplete || w.frame.batch.stats.OmittedFields != 1 {
				t.Fatalf("part=%d span=%v ranked=%d slots=%d stats=%+v", part, span, ranked, len(w.frame.batch.slots), w.frame.batch.stats)
			}
			w.Close()
		}
	}
}

// Compare a no-observer DetectInto and a detached ranking observation, then
// destroy both the request and all outputs before replay in the opposite order.
func TestCommittedCookieDetachedRanking(t *testing.T) {
	d, e := DefaultHTTPDetector()
	if e != nil {
		t.Fatal(e)
	}
	cfg, e := DefaultHTTPScreenConfig()
	if e != nil {
		t.Fatal(e)
	}
	w := new(HTTPRegionWorkspace)
	defer w.Close()
	for i, value := range append(memberTestCases(), "red; theme=red; theme=red; theme=red") {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			raw := memberTestFrame(value)
			before, e := d.DetectInto(raw, cfg, nil, w)
			if e != nil {
				t.Fatal(e)
			}
			type selected struct {
				index      int
				identifier bool
				rank       uint32
			}
			winners := make([]selected, 0, len(before.Regions.Fields))
			for _, r := range before.Regions.Fields {
				winners = append(winners, selected{r.Index, r.Identifier, math.Float32bits(r.Rank)})
			}
			var reference FieldSession
			want := map[ragel.FlowIdentity]memberSignature{}
			if e := reference.ResetHTTP(plans.FlowRequest, 0, func(r FieldResult) { want[r.Identity] = committedMember(&r) }); e != nil {
				t.Fatal(e)
			}
			if _, e := reference.Feed(raw, true); e != nil {
				t.Fatal(e)
			}
			var facts []HTTPRankFacts
			var scores []uint32
			w.ObserveRankFacts(func(f HTTPRankFacts, score float32) {
				facts = append(facts, f)
				scores = append(scores, math.Float32bits(score))
			})
			after, e := d.DetectInto(raw, cfg, nil, w)
			if e != nil {
				t.Fatal(e)
			}
			if before.Alert != after.Alert || before.Review != after.Review || before.Incomplete != after.Incomplete || before.Outcome != after.Outcome || before.Signals != after.Signals || before.ReviewTrees != after.ReviewTrees || before.ReviewFields != after.ReviewFields || !reflect.DeepEqual(before.Evidence, after.Evidence) || len(after.Regions.Fields) != len(winners) {
				t.Fatal("passive observation changed decision")
			}
			if len(facts) != after.Regions.Stats.InputFields || len(facts) == 0 {
				t.Fatalf("rank delivery %d/%d", len(facts), after.Regions.Stats.InputFields)
			}
			for j, v := range after.Regions.Fields {
				if (selected{v.Index, v.Identifier, math.Float32bits(v.Rank)}) != winners[j] {
					t.Fatal("passive selection changed")
				}
			}
			model, selection := w.ranker, w.selection
			compactNames := w.sparseDropsZeroSignalTopK()
			w.ObserveRankFacts(nil)
			clear(raw)
			clear(after.Regions.Fields)
			if _, err := d.DetectInto([]byte("GET /different HTTP/1.1\r\nCookie: z=9\r\n\r\n"), cfg, nil, w); err != nil {
				t.Fatal(err)
			}
			for i := len(facts) - 1; i >= 0; i-- {
				f := &facts[i]
				ref, found := want[f.Source.Identity]
				if !found || f.Index != i || f.State != ref.state || f.Source.RawStart != ref.span[0] || f.Source.RawEnd != ref.span[1] || f.Source.View != ref.view || f.Transform != ref.transform || f.RawStatus != ref.raw || f.Status != ref.status {
					t.Fatalf("wrong evidence at %d %d", i, f.Source.Identity.Part)
				}
				p, ok := f.Project()
				if ok != ref.complete {
					t.Fatalf("coverage i=%d part=%d state=%d got=%t expected=%t", i, f.Source.Identity.Part, f.State, ok, ref.complete)
				}
				if ok {
					var known [2]uint64
					for j, x := range p.Vector {
						if p.Has(j) {
							known[j>>6] |= 1 << (j & 63)
						}
						if math.Float32bits(x) != ref.bits[j] {
							t.Fatalf("i=%d part=%d d%d %08x vs %08x", i, f.Source.Identity.Part, j, math.Float32bits(x), ref.bits[j])
						}
					}
					if known != ref.known {
						t.Fatalf("mask i=%d part=%d %x vs %x", i, f.Source.Identity.Part, known, ref.known)
					}
				}
				v, ok := f.Rank(model)
				if !ok || math.Float32bits(v) != scores[i] {
					t.Fatalf("score i=%d %t %08x vs %08x", i, ok, math.Float32bits(v), scores[i])
				}
				scores[i] = math.Float32bits(v)
			}
			var values, names ragel.RegionTopK
			if err := values.Reset(selection); err != nil {
				t.Fatal(err)
			}
			selection.MinK = min(1, selection.MinK)
			if compactNames {
				selection.MinK = 0
			}
			if err := names.Reset(selection); err != nil {
				t.Fatal(err)
			}
			for i, v := range scores {
				h := &values
				if facts[i].Identifier {
					h = &names
				}
				h.Offer(i, math.Float32frombits(v))
			}
			var replay []selected
			for _, r := range values.Finish() {
				replay = append(replay, selected{r.Index, false, math.Float32bits(r.Score)})
			}
			for _, r := range names.Finish() {
				if selection.MaxK > 0 && len(replay) >= selection.MaxK {
					break
				}
				replay = append(replay, selected{r.Index, true, math.Float32bits(r.Score)})
			}
			if !reflect.DeepEqual(replay, winners) {
				t.Fatalf("selection %v vs %v", replay, winners)
			}
		})
	}
}
