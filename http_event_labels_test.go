//go:build minirehs_regions

package secvec

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

const eventSettings = `{"widgets":["books","分类"],"mode":"onclick=blue","label":"colors"}`

func FuzzEventLabelRecord(f *testing.F) {
	for _, s := range []string{eventSettings, `{"key":"onload=1","a":"b"}`, `{"k":"onload=1","K":"b"}`, `{"a":["b","c"],"k":"onload=paint()"}`} {
		f.Add(s, uint16(len(s)/2))
	}
	var s FieldSession
	assignment := regexp.MustCompile(`^[a-zA-Z0-9_]+=(?:[a-zA-Z]{1,10}|[0-9]{1,10})$`)
	f.Fuzz(func(t *testing.T, text string, n uint16) {
		if len(text) > fieldplan.MaxArgumentBytes || !utf8.ValidString(text) {
			return
		}
		i := int(n) % (len(text) + 1)
		argumentContractField(t, &s, []byte(text), i)
		r := argumentLabelReader(t, ragel.FieldIdentity)([]byte(text), i)
		if r.phase != eventDone || r.assignment == (HTTPFieldSpan{}) || r.end != int(r.summary.Bytes) || r.count < 2 || r.summary.JSON.Status != ragel.SyntaxComplete {
			return
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(text), &obj); err != nil || len(obj) != r.count {
			t.Fatal("invalid JSON or duplicate key")
		}
		lo, hi := r.assignment.Start, r.assignment.End
		if lo < 1 || lo >= hi || hi >= len(text) || text[lo-1] != '"' || text[hi-1] != '=' || strings.Count(text, "=") != 1 {
			t.Fatal("ambiguous match bounds")
		}
		key := text[lo:hi]
		for _, val := range obj {
			if item, ok := val.(string); ok && strings.HasPrefix(item, key) && assignment.MatchString(item) {
				return
			}
		}
		t.Fatal("assignment not bound to a scalar")
	})
}

func TestArgumentContractEventLabelScope(t *testing.T) {
	read := argumentLabelReader(t, ragel.FieldIdentity)
	for _, tc := range []struct {
		input string
		ok    bool
	}{
		{eventSettings, true},
		{`{"key":"onload=1","a":"b"}`, true},
		{`{"k":"onload=1","K":"b"}`, false},
		{`{"a":["b","c"],"k":"onload=paint()"}`, false},
	} {
		raw := []byte(tc.input)
		for i := 0; i <= len(raw); i++ {
			r := read(raw, i)
			if (r.phase == eventDone) != tc.ok || tc.ok && (r.end != len(raw) || r.assignment.End <= r.assignment.Start || r.count < 2) {
				t.Fatalf("cut %d: %q phase %d count %d", i, tc.input, r.phase, r.count)
			}
		}
	}
}
