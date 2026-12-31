//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

// A stand-in owner exercises the shape reducer without matching the
// final call name. No source bytes should be shared across chunks.
func TestProjectionOperands(t *testing.T) {
	const shape = "12 and renderobject(1,concat(0xAA,0xBB,(select(label(2=3,4))),0xCC))"
	scan := argumentContractPlan(t, ragel.SyntaxSQL, ragel.FieldIdentity, nil)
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
			result := scan([]byte(raw), cut)
			got, owner := vecplan.ProjectionOperands(result)
			known := result.Complete()
			if !known || got != tc.ok || owner {
				t.Fatalf("substitution %q split %d shape=%v", tc.sub, cut, got)
			}
		}
	}
}

// Verify ownership and every byte span separately from the syntax
// reducer. The buffer is just a dictionary of unrelated words.
func TestProjectionCoordinates(t *testing.T) {
	const words = "extractvalue 0xAA 0xBB 0xCC"
	scan := argumentContractPlan(t, ragel.SyntaxSQL, ragel.FieldIdentity, nil)
	read := func(text string) *ragel.OperandSummary {
		return scan([]byte(text), len(text))
	}
	a := read(words)
	spans := [4][2]int{{0, 12}, {13, 17}, {18, 22}, {23, 27}}
	s := ragel.SyntaxSummary{Processed: uint32(len(words))}
	if !vecplan.ProjectionReferences(a, spans, s) {
		t.Fatal("could not bind dictionary spans")
	}
	for _, at := range []int{0, 13, 16, 20, 24, 26} {
		if vecplan.ProjectionReferences(read(words[:at]+"?"+words[at+1:]), spans, s) {
			t.Errorf("accepted changed byte %d", at)
		}
	}
	for slot := range spans {
		b := spans
		b[slot][1]--
		if vecplan.ProjectionReferences(a, b, s) {
			t.Errorf("accepted partial span %d", slot)
		}
	}
	for _, why := range []ragel.SyntaxStatus{ragel.SyntaxByteLimit, ragel.SyntaxTokenLimit, ragel.SyntaxDepthLimit, ragel.SyntaxTruncated} {
		s.SQL.Status = why
		if vecplan.ProjectionReferences(a, spans, s) {
			t.Fatalf("accepted status %d", why)
		}
	}
}
