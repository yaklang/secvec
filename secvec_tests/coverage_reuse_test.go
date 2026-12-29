//go:build minirehs_regions

package secvec_tests

import (
	"fmt"
	"math"
	"reflect"
	"strings"
	"testing"

	sv "github.com/yaklang/secvec"
)

// The public dissection API returns borrowed buffers. Copy the observables
// before the next call. No detector, model, training or telemetry is involved.
type coverageSlot struct {
	Location sv.ParamLocation
	Value    string
	Field    sv.PVec2x
	Slot     sv.HTTPParamVector
}

type coverageSnapshot struct {
	Flow   sv.PVec2x
	Fields []coverageSlot
	Status int
}

func coverageDissect(t *testing.T, ws *sv.FlowWorkspace, wire, reply string) coverageSnapshot {
	t.Helper()
	req, resp := []byte(wire), []byte(reply)
	fd, vs := sv.DissectHTTPParamsInto(req, resp, ws)
	if len(vs) != len(fd.Params) || fd.AggPayloadVec != fd.Vec2x.ToPVec() {
		t.Fatal("invalid dissection shape")
	}
	got := coverageSnapshot{Flow: fd.Vec2x, Status: fd.StatusCode}
	for i, f := range fd.Params {
		if f.Vec != f.Vec2x.ToPVec() {
			t.Fatalf("field %d lost its nested prefix", i)
		}
		for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
			if math.Float32bits(vs[i][j]) != math.Float32bits(f.Vec2x[j]) {
				t.Fatalf("field %d slot prefix differs at %d", i, j)
			}
		}
		got.Fields = append(got.Fields, coverageSlot{f.Location, strings.Clone(f.Value), f.Vec2x, vs[i]})
	}
	clear(req)
	clear(resp)
	return got
}

func TestCoverageHTTPRepeatedFields(t *testing.T) {
	// Place the same value on either side of the historical eight-lane
	// commit boundary. Keep a scalar and two different shapes interleaved.
	for _, n := range []int{7, 8, 9, 15, 16, 17} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			choices := []string{"price(sum(item))", "mint", "2048", "paint(item)"}
			depths := []float32{.28, 0, 0, .14}
			want := make([]string, n)
			parts := make([]string, n)
			for i := range parts {
				want[i] = choices[i%len(choices)]
				parts[i] = "note=" + want[i]
			}
			q := strings.Join(parts, "&")
			var ws sv.FlowWorkspace
			for _, tc := range []struct {
				name, wire string
				loc        sv.ParamLocation
				code       float32
			}{
				{"query", "GET /cart?" + q + " HTTP/1.1\r\n\r\n", sv.LocQuery, .4},
				{"form", post(formType, q), sv.LocBody, .6},
				{"cookie", "GET / HTTP/1.1\r\nCookie: " + strings.Join(parts, "; ") + "\r\n\r\n", sv.LocCookie, 1},
			} {
				t.Run(tc.name, func(t *testing.T) {
					// A fresh workspace is an additional differential, never
					// the source of the role, count, or structure expectations.
					fresh := coverageDissect(t, new(sv.FlowWorkspace), tc.wire, "")
					seen := 0
					for _, f := range fresh.Fields {
						if f.Location != tc.loc {
							continue
						}
						if seen >= n || f.Value != want[seen] || f.Field[sv.Dim2xParamLocCode] != tc.code || f.Field[sv.DimBracketNesting] != depths[seen%len(choices)] {
							t.Fatalf("repeated slot %d of %d wrong order, role or depth %g", seen, n, f.Field[sv.DimBracketNesting])
						}
						seen++
					}
					if seen != n {
						t.Fatalf("physical repetitions retained %d of %d", seen, n)
					}
					for pass := 0; pass < 3; pass++ {
						got := coverageDissect(t, &ws, tc.wire, "")
						if !reflect.DeepEqual(got, fresh) {
							t.Fatalf("repeated fields changed under reuse on pass %d", pass)
						}
						other := coverageDissect(t, &ws, "GET /?size=24 HTTP/1.1\r\n\r\n", "")
						for _, f := range other.Fields {
							if f.Location == sv.LocCookie || f.Location == sv.LocBody || f.Location == sv.LocQuery && (f.Value != "24" || f.Field[sv.DimBracketNesting] != 0) {
								t.Fatal("short following request kept a prior value")
							}
						}
					}
				})
			}
		})
	}
}

func TestCoverageHTTPHeaderReuse(t *testing.T) {
	// Identical values, ASCII-folded names and a near neighbor exercise
	// public cache eligibility. No assumptions about a private cache hit.
	const tail = "\r\nAccept: text/plain\r\n\r\n"
	const a = "GET /cart?size=2 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Reader/1.0" + tail
	const b = "GET /cart?size=2 HTTP/1.1\r\nHost: example.test\r\nuSeR-aGeNt: Reader/1.0" + tail
	const c = "GET /cart?size=2 HTTP/1.1\r\nHost: example.test\r\nUser-Agent: Reader/1.1" + tail
	const noAgent = "GET /cart?size=2 HTTP/1.1\r\nHost: example.test" + tail
	const reply = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nmint"
	var ws sv.FlowWorkspace
	for pass, item := range []struct{ wire, resp string }{{a, ""}, {b, ""}, {c, reply}, {a, reply}, {noAgent, ""}, {b, reply}, {a, ""}} {
		fresh := coverageDissect(t, new(sv.FlowWorkspace), item.wire, item.resp)
		hot := coverageDissect(t, &ws, item.wire, item.resp)
		if !reflect.DeepEqual(fresh, hot) {
			t.Errorf("header or response data crossed messages on pass %d", pass)
		}
		status := 0
		if item.resp != "" {
			status = 200
		}
		if hot.Status != status || hot.Flow[sv.Dim2xHTTPStatus2xx3xx] != float32(status/200) {
			t.Fatalf("wrong response attached on pass %d", pass)
		}
		queries := 0
		for _, f := range hot.Fields {
			if f.Location != sv.LocQuery {
				continue
			}
			queries++
			if f.Value != "2" || f.Field[sv.DimNumericPurity] != 1 || f.Field[sv.Dim2xParamLocCode] != .4 {
				t.Fatalf("header acquired query evidence on pass %d", pass)
			}
		}
		if queries != 1 {
			t.Errorf("query count=%d on pass %d", queries, pass)
		}
	}
}

func TestCoverageHTTPQueryCookieBodyIsolation(t *testing.T) {
	const value = "paint(item)"
	const body = "note=" + value
	wire := strings.Replace(post(formType, body), "/cart ", "/cart?note="+value+" ", 1)
	wire = strings.Replace(wire, "Host: example.test\r\n", "Host: example.test\r\nCookie: note="+value+"\r\n", 1)
	got := coverageDissect(t, new(sv.FlowWorkspace), wire, "")
	want := map[sv.ParamLocation]float32{sv.LocQuery: .4, sv.LocCookie: 1, sv.LocBody: .6}
	var first *coverageSlot
	for i := range got.Fields {
		f := &got.Fields[i]
		if f.Value != value {
			continue
		}
		code, ok := want[f.Location]
		if !ok || f.Field[sv.Dim2xParamLocCode] != code || f.Field[sv.DimBracketNesting] != .14 {
			t.Fatalf("duplicate content lost location %v or its own projection", f.Location)
		}
		if first != nil {
			for j := 0; j < sv.Dim2xHasHTTPCtx; j++ {
				if math.Float32bits(first.Field[j]) != math.Float32bits(f.Field[j]) {
					t.Errorf("same raw spelling differs across roles at coordinate %d", j)
				}
			}
		}
		first = f
		delete(want, f.Location)
	}
	if len(want) != 0 {
		t.Errorf("missing physical roles %v", want)
	}
}

// A pure parser may reuse a cache internally, but callers can replace a
// buffer in place. The address and byte count alone never identify a value.
func TestCoverageHTTPInPlaceEdits(t *testing.T) {
	const slot = "note=XXXX"
	const title = "User-Agent: Reader/1.0"
	for _, tc := range []struct {
		name, wire string
		loc        sv.ParamLocation
	}{
		{"query", "GET /cart?" + slot + "&" + slot + " HTTP/1.1\r\n" + title + "\r\n\r\n", sv.LocQuery},
		{"cookie", "GET /cart HTTP/1.1\r\n" + title + "\r\nCookie: " + slot + "; " + slot + "\r\n\r\n", sv.LocCookie},
		{"form", post(formType, slot+"&"+slot), sv.LocBody},
		{"json", post("application/json", "{\"cart\":[\"XXXX\",\"XXXX\"]}"), sv.LocBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var ws sv.FlowWorkspace
			buf := []byte(tc.wire)
			left, right := strings.Index(tc.wire, "XXXX"), strings.LastIndex(tc.wire, "XXXX")
			if left < 0 || right <= left {
				t.Fatal("need two independent inputs")
			}
			for step, want := range [][2]string{{"f(x)", "2048"}, {"mint", "f(x)"}, {"2048", "mint"}, {"f(x)", "f(x)"}, {"2048", "2048"}, {"f(x)", "2048"}} {
				copy(buf[left:], want[0])
				copy(buf[right:], want[1])
				if offset := strings.Index(tc.wire, title); offset >= 0 {
					buf[offset+len(title)-1] = byte('0' + step%2)
				}
				fd, params := sv.DissectHTTPParamsInto(buf, nil, &ws)
				n := 0
				for j, f := range fd.Params {
					if f.Location != tc.loc {
						continue
					}
					if n >= len(want) || f.Value != want[n] || j >= len(params) {
						t.Fatalf("edit %d has wrong occurrence at %d", step, n)
					}
					raw := want[n]
					depth := float32(0)
					if raw == "f(x)" {
						depth = .14
					}
					if f.Vec2x[sv.DimBracketNesting] != depth || params[j][sv.DimBracketNesting] != depth || (f.Vec2x[sv.DimNumericPurity] == 1) != (raw == "2048") {
						t.Errorf("edit %d slot %d retained the preceding shape", step, n)
					}
					rankCount := 0
					for _, e := range sv.ExplainSlice(f.Vec2x[:], 0) {
						if e.Index != sv.DimBracketNesting {
							continue
						}
						rankCount++
						if depth == 0 || e.Value != depth || e.Name != sv.AllDimSpecs()[sv.DimBracketNesting].Name {
							t.Errorf("stale nesting explanation for edit %d slot %d", step, n)
						}
					}
					if rankCount > 1 || (rankCount == 1) != (depth > 0) {
						t.Errorf("nesting explanation count changed for edit %d slot %d", step, n)
					}
					n++
				}
				if n != len(want) {
					t.Fatalf("edit %d retained %d of two field occurrences", step, n)
				}
			}
		})
	}
}

// Use only the public prefix shared by the two field representations.
// Each byte contributes exactly once, including the last byte after each
// common block boundary. The character counts supply an independent oracle.
func TestCoverageHTTPFieldHistogram(t *testing.T) {
	var ws sv.FlowWorkspace
	for _, width := range []int{15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257} {
		left := strings.Repeat("a", width-1) + "b"
		right := strings.Repeat("a", width)
		wire := post(formType, "id="+left+"&id="+right+"&id="+left)
		got := coverageDissect(t, &ws, wire, "")
		p := 1 / float64(width)
		entropy := -(p*math.Log2(p) + (1-p)*math.Log2(1-p)) / 8
		n := 0
		for _, slot := range got.Fields {
			if slot.Location != sv.LocBody {
				continue
			}
			h, val := entropy, left
			if n == 1 {
				h, val = 0, right
			}
			if slot.Value != val || math.Abs(float64(slot.Field[sv.DimShannonEntropy])-h) > 1e-6 ||
				math.Abs(float64(slot.Field[sv.DimPayloadLenLog])-math.Log1p(float64(width))/math.Log(4097)) > 1e-6 {
				t.Errorf("field width %d occurrence %d failed independent histogram check", width, n)
			}
			n++
		}
		if n != 3 {
			t.Fatalf("field width %d consumed %d of three occurrences", width, n)
		}
	}
}
