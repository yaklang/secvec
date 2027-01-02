//go:build minirehs_regions

package secvec_tests

import (
	"net/url"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec"
)

const (
	testQuotedList  = `"[\"red\",\"blue\",\"warm_white\",\"large\",\"circle\",\"sample\",\"small\",\"purple\"]"`
	testLabelRecord = `[{"code":"CAT123","title":"Caf\u00e9 \u00e9t\u00e9 \u00e0 l\u00e9gumes \u00e0 c\u00f4t\u00e9 \u00e9t\u00e9"}]`
)

func labelWire(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func TestNativeFieldMappingLimit(t *testing.T) {
	// Alternate gaps to create exactly one run per repetition.
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{
		Languages: ragel.SyntaxJSON, Field: ragel.FieldPercent, MaxFieldEdits: 2 * ragel.MaxSyntaxEdits,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{ragel.MaxSyntaxEdits, ragel.MaxSyntaxEdits + 1} {
		s.Reset()
		s.Push([]byte(strings.Repeat("%61x%62yz", n)))
		s.Finish()
		m := s.FieldSyntax()
		if m.MapLimited || m.EditRuns() != n || secvec.HTTPMappingAvailable(m, ragel.FieldPercent) != (n <= ragel.MaxSyntaxEdits) {
			t.Fatalf("native proof followed the optional mapping budget at %d runs", n)
		}
	}
}
