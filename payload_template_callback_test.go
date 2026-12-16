package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestTemplateCallbackBinding(t *testing.T) {
	const form = `{{ app.request.query.filter('item', 0, 1024, {"options": "to_upper"}) }}`
	eng := getRulesEngine()
	for _, prog := range []*ragel.Program{eng.prog, eng.prog.PureGoView()} {
		sc, err := prog.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sc.Close() })
		check := func(raw, want string, extended bool) {
			t.Helper()
			b := []byte(raw)
			opts := ragel.StreamOptions{CollectRawLayout: true, ExtendedLayout: extended}
			if _, err := prog.ScanStream(b, 0, opts, sc); err != nil {
				t.Fatal(err)
			}
			m := argumentLayout{b, sc.TrackRuns(ragel.TrackRaw)}
			if got := m.requestFilter(); string(got) != want || executionCallback(got) {
				t.Fatalf("callback %q, want %q in %q", got, want, raw)
			}
		}
		check(form, "to_upper", true)
		check(form, "", false)
		check(`{{app.request.cookies.filter(2,null,1024,{'options':'trim'})}}`, "trim", true)
		for _, pair := range [][2]string{
			{"app.request", "app.response"}, {"query", "template"}, {"filter(", "filterName("},
			{"'item'", "key()"}, {"'item'", "'item\""}, {", 0,", ", f(),"}, {"1024", "1023"},
			{"1024", "01024"}, {"1024", "1024, 0"}, {"options", "label"},
			{`"options"`, `"options": "trim", "options"`}, {"to_upper", "to_upper()"},
			{"to_upper", "to__upper"}, {"to_upper", ""}, {"}}", "} trailing }"},
		} {
			check(strings.Replace(form, pair[0], pair[1], 1), "", true)
		}
		for i := 1; i < len(form); i++ {
			check(form[:i], "", true)
		}
		check("Example: "+form, "", true)
		check(form+" note", "", true)
		check(form+form, "", true)
		check(form, "to_upper", true)
	}
	for _, name := range []string{"exec", "System", "SHELL_EXEC", "passthru"} {
		if !executionCallback([]byte(name)) || executionCallback([]byte(name+"s")) {
			t.Errorf("wrong callback boundary for %q", name)
		}
	}
}
