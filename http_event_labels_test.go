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
	s, err := ragel.NewSyntaxState(ragel.SyntaxOptions{Languages: ragel.SyntaxJSON}, nil)
	if err != nil {
		f.Fatal(err)
	}
	s.SetTokenReducer(reduceLabels)
	assignment := regexp.MustCompile(`^[a-zA-Z0-9_]+=(?:[a-zA-Z]{1,10}|[0-9]{1,10})$`)
	f.Fuzz(func(t *testing.T, text string, n uint16) {
		if len(text) > fieldplan.MaxArgumentBytes || !utf8.ValidString(text) {
			return
		}
		s.Reset()
		i := int(n) % (len(text) + 1)
		s.Push([]byte(text[:i]))
		s.Push([]byte(text[i:]))
		v := s.Finish()
		r := s.Reduction()
		if r[labelPhase] != eventDone || r[eventMatch] == 0 || r[labelEnd] != v.Bytes || r[labelCount] < 2 || v.JSON.Status != ragel.SyntaxComplete {
			return
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(text), &obj); err != nil || len(obj) != int(r[labelCount]) {
			t.Fatal("invalid JSON or duplicate key")
		}
		lo, hi := int(r[eventMatch]>>32), int(uint32(r[eventMatch]))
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
