//go:build minirehs_regions

package secvec

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// A stand-in owner exercises the shape reducer without matching the
// final call name. No source bytes should be shared across chunks.
func TestProjectionOperands(t *testing.T) {
	const shape = "12 and renderobject(1,concat(0xAA,0xBB,(select(label(2=3,4))),0xCC))"
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxSQL}, nil)
	if err != nil {
		t.Fatal(err)
	}
	s.SetTokenReducer(reduceSQLArgument)
	for _, tc := range []struct {
		old, sub string
		ok       bool
	}{
		{"", "", true},
		{"0xAA,", "", true},
		{"2=3,4", "2=3,4,5", true},
		{"0xAA,", "0xAA,0xDD,", false},
		{"0xAA,0xBB,", "", false},
		{"12 and ", "", false},
		{"12 and ", "title and ", false},
		{"concat", "label", false},
		{"select", "label", false},
		{"2=3,4", "2=3", false},
		{"2=3,4", "2=3,", false},
		{"2=3,4", "2=a,4", false},
		{"2=3,4", "2=3 4,5", false},
		{"2=3,4", "2=3),label(4", false},
		{"0xCC))", "0xCC)", false},
		{"0xCC))", "0xCC))tail", false},
	} {
		raw := strings.Replace(shape, tc.old, tc.sub, 1)
		for cut := 0; cut <= len(raw); cut++ {
			s.Reset()
			s.Push([]byte(raw[:cut]))
			s.Push([]byte(raw[cut:]))
			v := s.Finish()
			a := (*argumentState)(s.Reduction())
			if got := byte(a[argFacts]>>sqlConstructShift) == xmlBound; got != tc.ok || a.xmlProjectionBound(v, nil, raw) {
				t.Fatalf("substitution %q split %d shape=%v", tc.sub, cut, got)
			}
		}
	}
}

// Verify ownership and every byte span separately from the syntax
// reducer. The buffer is just a dictionary of unrelated words.
func TestProjectionCoordinates(t *testing.T) {
	const words = "extractvalue 0xAA 0xBB 0xCC"
	pos := func(start, end uint64) uint64 { return start<<32 | end }
	a := argumentState{
		argFacts:     (uint64(xmlBound) | uint64(xmlExtra)<<8) << sqlConstructShift,
		argStyleCall: pos(0, 12), argFirstCall: pos(13, 17), argCallee: pos(18, 22), argSecondCall: pos(23, 27),
	}
	s := ragel.SyntaxSummary{Processed: uint32(len(words))}
	if !a.xmlProjectionBound(&s, nil, words) {
		t.Fatal("could not bind dictionary spans")
	}
	for _, at := range []int{0, 13, 16, 20, 24, 26} {
		if a.xmlProjectionBound(&s, nil, words[:at]+"?"+words[at+1:]) {
			t.Errorf("accepted changed byte %d", at)
		}
	}
	for _, slot := range []int{argFirstCall, argCallee, argSecondCall, argStyleCall} {
		b := a
		b[slot]--
		if b.xmlProjectionBound(&s, nil, words) {
			t.Errorf("accepted partial span %d", slot)
		}
	}
	for _, why := range []ragel.SyntaxStatus{ragel.SyntaxByteLimit, ragel.SyntaxTokenLimit, ragel.SyntaxDepthLimit, ragel.SyntaxTruncated} {
		s.SQL.Status = why
		if a.xmlProjectionBound(&s, nil, words) {
			t.Fatalf("accepted status %d", why)
		}
	}
}

func TestConstructedOperandLocation(t *testing.T) {
	const value = "12 and chr(65) || chr(66) || chr(67) = label(reverse(chr(65)),null)"
	_, cfg, w := screenWorker(t)
	d, err := DefaultHTTPDetector()
	if err != nil {
		t.Fatal(err)
	}
	path := url.PathEscape(value)
	for _, tc := range []struct {
		leaf, header string
		loc          ParamLocation
		match        bool
	}{
		{path, "report", LocPath, true},
		{"report", value, LocHeader, true},
		{url.QueryEscape(value), "report", LocPath, false},
		{url.PathEscape(path), "report", LocPath, false},
		{"report", path, LocHeader, false},
		{path + "%", "report", LocPath, false},
		{path[:len(path)/2], path[len(path)/2:], LocPath, false},
		{"report", value + "x", LocHeader, false},
		{"report", "12 and label(height) = 7 and width > 11", LocHeader, false},
	} {
		raw := []byte("GET /items/" + tc.leaf + " HTTP/1.1\r\nHost: example.test\r\nX-Label: " + tc.header + "\r\n\r\n")
		r, advice, err := d.ShadowInto(raw, cfg, nil, w, HTTPShadowOptions{Input: HTTPInputComplete})
		if err != nil || (r.Evidence.Kind == HTTPBehaviorSQL) != tc.match || tc.match && (r.Incomplete || !r.Alert || r.Evidence.Location != tc.loc || advice.Basis != HTTPBasisUnknown) {
			t.Errorf("loc=%v want=%v evidence=%+v alert=%v incomplete=%v basis=%d err=%v", tc.loc, tc.match, r.Evidence, r.Alert, r.Incomplete, advice.Basis, err)
		}
	}
}
