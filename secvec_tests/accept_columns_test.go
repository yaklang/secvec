package secvec_tests

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
	"github.com/yaklang/secvec/plans"
	"hash/fnv"
	"strings"
	"testing"
)

// The spelling oracle and signed sketch are independent of the compiled
// header dictionary and the detector's token projection.
type expectHeaderBytes string

func (c expectHeaderBytes) Contains(b []byte) bool { return bytes.ContainsAny(b, string(c)) }
func expectHeaderLower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 32
	}
	return c
}
func expectHeaderKey(b []byte) bool {
	for _, c := range b {
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0 {
			continue
		}
		return false
	}
	return len(b) > 0
}
func expectHeaderSketch(prefix string, raw []byte) (v [secvec.Dim2xHTTPSketchCount]float32) {
	h := fnv.New64a()
	h.Write([]byte(prefix))
	h.Write(bytes.ToLower(raw))
	x := h.Sum64()
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x ^= x >> 31
	v[x%uint64(len(v))] = 1 - 2*float32((x>>7)&1)
	return
}

var acceptTestColumns = func() *ragel.PropertyColumnPlan {
	p, err := plans.RequestHead().CompileColumns(plans.AcceptColumn())
	if err != nil {
		panic(err)
	}
	return p
}()

func readParameterLine(t testing.TB, b, scratch []byte, hash bool, f *ragel.PropertyLine, cols *ragel.PropertyColumns) []byte {
	t.Helper()
	cols.Reset(acceptTestColumns)
	var facts ragel.PropertyFacts
	row, _, _ := plans.RequestHead().Properties().Open(b, scratch, hash, 0, len(b), f, &facts, nil, cols)
	return row
}
func TestAcceptColumnBoundaries(t *testing.T) {
	var cols ragel.PropertyColumns
	var field ragel.PropertyLine
	var scratch [48]byte
	for _, tc := range []struct {
		text string
		ok   bool
	}{
		{"text/plain;q=0.", true},
		{"text/plain;q=0.0000", false},
		{" *" + "/* ; Q=1.000 ", true},
		{"image/*;q=1.001", false},
		{"application/signed-exchange; V=b3 ; q=0", true},
		{"application/signed-exchange;v=b4", false},
		{"audio/mpeg ; codecs='a, b' ;q=1", true},
		{"audio/mpeg ; codecs='a,,b' ;q=1", false},
		{"video/mp4;codecs=\"x,y\", application/json;q=0.5", true},
		{"video/mp4;codecs=\"x,y", false},
		{"text/plain ; codecs=one", false},
		{"video/mp4;codecs=" + strings.Repeat("a", 127), true},
		{"video/mp4;codecs=" + strings.Repeat("a", 128), false},
		{"text/" + strings.Repeat("a", 127) + ";q=0.1, */*", true},
		{"text/" + strings.Repeat("a", 128) + ";q=0.1, */*", false},
		{"text/plain; q=\xff", false},
		{"audio/mpeg; codecs=\"" + strings.Repeat("z", 128) + ",x\"", false},
	} {
		if got := plans.AcceptNegotiation([]byte(tc.text)); got != tc.ok {
			t.Fatal("value", tc.text, got)
		}
		b := []byte("Accept: " + tc.text + " \t\r\n")
		readParameterLine(t, b, scratch[:], false, &field, &cols)
		if field.Role != plans.HeaderAccept || field.ValueTags&plans.MarkParameter == 0 || plans.HeaderParameterCandidate(&field, &cols) == tc.ok {
			t.Fatal("column", tc.text)
		}
		if !plans.HeaderParameterCandidate(&field, nil) {
			t.Fatal("absent column classified as negotiation")
		}
		expected, ok := cols.Result()
		if !ok {
			t.Fatal("missing value facts")
		}
		for i := 0; i <= len(b); i++ {
			const origin = 11
			cols.Reset(acceptTestColumns)
			var reader ragel.PropertyReader
			if err := reader.Reset(plans.RequestHead().Properties(), origin, -1, &cols); err != nil {
				t.Fatal(err)
			}
			var e ragel.PropertyEvent
			var ctl ragel.PropertyFacts
			n, done, err := reader.Next(b[:i], false, &e, &ctl)
			if err != nil || n != i {
				t.Fatal(i, n, err)
			}
			if !done {
				if _, ready := cols.Result(); ready {
					t.Fatal("premature evidence", i)
				}
				n, done, err = reader.Next(b[i:], true, &e, &ctl)
				if err != nil || !done || n+i != len(b) {
					t.Fatal("completion", i, n, err)
				}
			}
			got, ready := cols.Result()
			if !ready || got.Start != expected.Start+origin || got.End != expected.End+origin || got.Forms != expected.Forms || got.Prefix != expected.Prefix || got.Status != expected.Status || plans.HeaderParameterCandidate(&e.PropertyLine, &cols) == tc.ok {
				t.Fatal("split", i, tc.text, got.Forms, got.Prefix, ready)
			}
		}
	}
	readParameterLine(t, []byte("Other: first\r\n"), scratch[:], false, &field, &cols)
	if _, ok := cols.Result(); ok {
		t.Fatal("cross-field form retained")
	}
}

func acceptFixtureRows() []struct{ lines, want string } {
	const valid = "video/mp4;codecs=\"x,y\";q=0.9"
	const invalid = "audio/aac;q=1.01"
	const tag = "aCcEpT: "
	return []struct{ lines, want string }{
		{tag + valid, ""},
		{tag + invalid, invalid},
		{tag + valid + "\r\n" + tag + invalid, invalid},
		{tag + invalid + "\r\n" + tag + valid, invalid},
		{tag + valid + "\r\nX-Aux: first\r\n" + tag + valid, ""},
		{tag + "text/" + strings.Repeat("a", 128) + ";q=0.1", "text/" + strings.Repeat("a", 128) + ";q=0.1"},
		{tag + "text/" + strings.Repeat("a", 127) + ";q=0.1", ""},
	}
}
func TestAcceptFlowReuse(t *testing.T) {
	var w secvec.FlowWorkspace
	for i, tc := range acceptFixtureRows() {
		req := []byte("GET /items HTTP/1.1\r\nHost: example.invalid\r\n" + tc.lines + "\r\n\r\n")
		owned := secvec.DissectHTTP(req, nil, secvec.FlowMeta{})
		for _, r := range []*secvec.FlowDissection{&owned, secvec.DissectHTTPInto(req, nil, &w)} {
			seen := 0
			for _, f := range r.Params {
				if f.Location == secvec.LocHeader && f.Name == "accept" {
					seen++
					if f.Value != tc.want {
						t.Fatalf("case %d: wrong value length %d", i, len(f.Value))
					}
				}
			}
			if seen > 1 || (seen == 0) != (tc.want == "") {
				t.Fatal(i, seen)
			}
		}
	}
}
func TestAcceptColumnReuseAllocs(t *testing.T) {
	b := []byte("Accept: audio/music;codecs=\"x.1, y.2\";q=0.25\r\n")
	var cols ragel.PropertyColumns
	var ctl ragel.PropertyFacts
	var line ragel.PropertyLine
	var scratch [48]byte
	if a := testing.AllocsPerRun(200, func() {
		cols.Reset(acceptTestColumns)
		plans.RequestHead().Properties().Open(b, scratch[:], false, 0, len(b), &line, &ctl, nil, &cols)
		if line.Role != plans.HeaderAccept || plans.HeaderParameterCandidate(&line, &cols) {
			t.Fatal("media column")
		}
	}); a != 0 {
		t.Fatalf("allocations %g", a)
	}
}
