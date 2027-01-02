//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"github.com/yaklang/secvec/projector"
)

// Collect only committed projections. Partial measurements are observable
// for diagnostics, but they cannot be used as a model-ready vector.
type featureSample struct {
	origin  secvec.FieldWitness
	vector  secvec.PVec2x
	partial bool
}
type featureFieldSink []featureSample

func (s *featureFieldSink) keep(r secvec.FieldResult) {
	v, ready := r.Vector()
	if r.State == secvec.FieldPartial {
		v = secvec.PVec2x(r.Projection.Vector)
	} else if !ready {
		return
	}
	*s = append(*s, featureSample{
		origin: secvec.FieldWitness{Identity: r.Identity, View: r.View, RawStart: r.Facts.RawStart, RawEnd: r.Facts.RawEnd},
		vector: v, partial: r.State == secvec.FieldPartial,
	})
}

// A common prefix can feed both lanes. A changed suffix starts exactly
// one derived lane per field and cannot borrow a sibling's origin.
func TestFeatureFlowViewAccounting(t *testing.T) {
	const raw = "n=123&n=1%32&n=1%32"
	for _, kind := range []ragel.FlowKind{plans.FlowQuery, plans.FlowForm} {
		var s secvec.FieldSession
		var out featureFieldSink
		if err := s.Reset(kind, 0, out.keep); err != nil {
			t.Fatal(err)
		}
		for i := range raw {
			if n, err := s.Feed([]byte(raw[i:i+1]), i == len(raw)-1); err != nil || n != 1 {
				t.Fatalf("byte=%d n=%d err=%v", i, n, err)
			}
		}
		stats := s.Coverage().Flow
		if stats.WireBytes != len(raw) || stats.Fields != 6 || stats.FieldBytes != 14 || stats.SharedBytes != 8 || stats.DerivedStarts != 2 || stats.DerivedBytes != 2 || stats.UnboundBytes != 0 || stats.Dropped != 0 {
			t.Fatalf("source %d, logical lane accounting %+v", kind, stats)
		}
		// Only values subscribe to the phrase reader. A fork copies its
		// prefix state. Eleven raw and two changed suffix bytes are the
		// upper bound, even if a recognizer can short-circuit sooner.
		if stats.PhraseStarts != 3 || stats.PhraseForks != 2 || stats.PhraseBytes > 13 ||
			stats.PhraseShared > 5 || stats.PhraseShared > stats.PhraseBytes {
			t.Errorf("source %d, phrase producer restarted or repeated a prefix: %+v", kind, stats)
		}
		origin := []int{2, strings.Index(raw, "1%32"), strings.LastIndex(raw, "1%32")}
		i := 0
		for _, row := range out {
			f := row.origin
			if f.Identity.Part != plans.FlowQueryValue && f.Identity.Part != plans.FlowFormValue {
				continue
			}
			width, view := 4, ragel.PercentView
			if kind == plans.FlowForm {
				view = ragel.FormView
			}
			if i == 0 {
				width, view = 3, ragel.RawView
			}
			if i >= len(origin) || f.RawStart != origin[i] || f.RawEnd != origin[i]+width || f.View != view || row.vector[secvec.DimNumericPurity] != 1 {
				t.Fatalf("value=%d wrong provenance or numeric facts %+v", i, f)
			}
			i++
		}
		if i != len(origin) {
			t.Fatalf("values=%d want %d", i, len(origin))
		}
	}
}

// A scalar control narrows missing input coverage to framing/role binding.
// No public embedding API is called to rediscover a child inside the body.
func TestFeatureStructuredBodyChildCommit(t *testing.T) {
	const digits = "2048"
	for _, tc := range []struct{ name, media, body string }{
		{"form", "application/x-www-form-urlencoded", "amount=" + digits},
		{"json", "application/json", "{\"amount\":\"" + digits + "\"}"},
		{"nested", "application/json", "{\"items\":[{\"amount\":\"" + digits + "\"}]}"},
		{"multipart", "multipart/form-data; boundary=paper", "--paper\r\nContent-Disposition: form-data; name=\"amount\"\r\n\r\n" + digits + "\r\n--paper--\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s secvec.FieldSession
			var dst featureFieldSink
			const base = 13
			wire := fmt.Sprintf("POST /cart HTTP/1.1\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", tc.media, len(tc.body), tc.body)
			start := base + strings.LastIndex(wire, digits)
			if err := s.Reset(plans.FlowRequest, base, dst.keep); err != nil {
				t.Fatal(err)
			}
			numberEvents := 0
			if err := s.ObserveGrammar(func(e ragel.GrammarEvent) {
				if e.Kind == ragel.GrammarNumber && e.RawStart == start && e.RawEnd == start+len(digits) && e.Value == (ragel.Constant{Numerator: 2048, Denominator: 1}) {
					numberEvents++
				}
			}); err != nil {
				t.Fatal(err)
			}
			for i := 0; i < len(wire); {
				end := min(i+3, len(wire))
				piece := []byte(wire[i:end])
				n, err := s.Feed(piece, end == len(wire))
				clear(piece)
				if err != nil || n != end-i {
					t.Fatalf("at=%d n=%d err=%v", i, n, err)
				}
				i = end
			}
			st := s.Coverage().Flow
			if !s.Coverage().Done || st.WireBytes != len(wire) || st.Dropped != 0 || st.UnboundBytes != 0 {
				t.Fatalf("framing %+v", st)
			}
			fields := 0
			for _, row := range dst {
				if row.origin.RawStart != start || row.origin.RawEnd != start+len(digits) {
					continue
				}
				fields++
				if row.vector[secvec.DimNumericPurity] != 1 || row.origin.Identity.Discontinuous {
					t.Errorf("detached scalar %+v purity=%g", row.origin, row.vector[secvec.DimNumericPurity])
				}
			}
			if numberEvents != 1 || fields != 1 {
				t.Errorf("expected one physical number and projected child at [%d,%d), got %d events %d projections; unavailable=%d", start, start+len(digits), numberEvents, fields, s.Coverage().Unavailable)
			}
		})
	}
}

// The projection may expose valid measurements during migration. Independently
// guard readiness for full model use. The reference runs only in this offline
// test and never supplies inputs to the compiled field session.
func TestFeatureFullFieldParity(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		kind                       ragel.FlowKind
		prefix, spelling, semantic string
	}{
		{"scalar", plans.FlowPayload, "", "2048", "2048"},
		{"payload", plans.FlowPayload, "", "price(sum(item))", "price(sum(item))"},
		{"query", plans.FlowQuery, "note=", "price(sum(item))", "price(sum(item))"},
		{"cookie", plans.FlowCookie, "note=", "price(sum(item))", "price(sum(item))"},
		{"form", plans.FlowForm, "note=", "blue+green", "blue green"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s secvec.FieldSession
			var out featureFieldSink
			if err := s.Reset(tc.kind, 0, out.keep); err != nil {
				t.Fatal(err)
			}
			b := []byte(tc.prefix + tc.spelling)
			n, err := s.Feed(b, true)
			clear(b)
			if err != nil || n != len(b) || !s.Coverage().Done {
				t.Fatalf("feed %d/%d err=%v", n, len(b), err)
			}
			state := s.Coverage()
			ref := secvec.EmbedPayload2xString(tc.semantic)
			seen, partial := 0, 0
			for _, row := range out {
				if row.partial {
					partial++
				}
				if row.origin.RawStart != len(tc.prefix) || row.origin.RawEnd != len(b) {
					continue
				}
				seen++
				var mismatches []int
				for k := 0; k < secvec.Dim2xHasHTTPCtx; k++ {
					// Only the transaction can supply traffic-side coordinates.
					if k >= 60 && k < secvec.DimPVec {
						continue
					}
					if math.Float32bits(row.vector[k]) != math.Float32bits(ref[k]) {
						mismatches = append(mismatches, k)
					}
				}
				if row.partial || len(mismatches) > 0 {
					t.Errorf("complete field required before model use: partial=%t differing payload coordinates=%v", row.partial, mismatches)
				}
			}
			if seen != 1 || state.Partial != partial || partial > 0 && !state.Incomplete() {
				t.Errorf("targets=%d partial rows=%d coverage=%+v", seen, partial, state)
			}
		})
	}
}

// A detached model input must not keep a borrowed buffer, a workspace,
// a getter or an interface that can provide arbitrary field data.
func TestFeatureDetachedProjectionBoundary(t *testing.T) {
	var check func(reflect.Type, string)
	check = func(x reflect.Type, path string) {
		switch x.Kind() {
		case reflect.Pointer, reflect.UnsafePointer, reflect.Uintptr, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan, reflect.String:
			t.Errorf("borrowable state in %s (%s)", path, x)
		case reflect.Struct:
			for i := 0; i < x.NumField(); i++ {
				f := x.Field(i)
				check(f.Type, path+"."+f.Name)
			}
		case reflect.Array:
			check(x.Elem(), path+"[]")
		}
	}
	for _, v := range []any{ragel.FieldFacts{}, ragel.GrammarEvent{}, projector.Projection{}, secvec.ProjectedField{}, secvec.ProjectionProgress{}} {
		x := reflect.TypeOf(v)
		check(x, x.String())
	}

	// A numeric observation can be committed without an input slice,
	// terminal plan, HTTP adapter or workspace. Missing is not zero.
	f := ragel.FieldFacts{Role: plans.QueryValue, RawStart: 11, RawEnd: 19}
	f.Raw.Bytes = 8
	f.Raw.Surface.Committed = true
	f.Raw.Surface.Depth = 2
	var row projector.Projection
	if !projector.Into(&f, ragel.RawView, &row) || !row.Has(secvec.DimBracketNesting) || row.Vector[secvec.DimBracketNesting] != .28 || row.Has(secvec.Dim2xHasHTTPCtx) || row.Complete() {
		t.Fatal("partial structure lost or misrepresented as a complete model input")
	}
	f.Raw.Surface.Depth = 0
	var next projector.Projection
	if !projector.Into(&f, ragel.RawView, &next) || !next.Has(secvec.DimBracketNesting) || next.Vector[secvec.DimBracketNesting] != 0 || row.Vector[secvec.DimBracketNesting] != .28 {
		t.Fatal("measured zero lost, or next projection modified the previous snapshot")
	}
	if projector.Into(nil, ragel.RawView, &next) || next != (projector.Projection{}) {
		t.Fatal("failed projection retained previous output")
	}
}
