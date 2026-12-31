package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/vecplan"
)

func TestTemplateCallbackBinding(t *testing.T) {
	const form = `{{ app.request.query.filter('item', 0, 1024, {"options": "to_upper"}) }}`
	for _, portable := range []bool{false, true} {
		short, full := contractLayoutReader(t, portable, false), contractLayoutReader(t, portable, true)
		check := func(raw, want string, extended bool) {
			t.Helper()
			read := short
			if extended {
				read = full
			}
			read(t, []byte(raw), func(l contractLayout) {
				lo, hi, execution := l.facts.requestFilterSpan()
				if lo < 0 || hi < lo || hi > len(raw) {
					t.Fatalf("callback span %d..%d in %d bytes", lo, hi, len(raw))
				}
				if got := raw[lo:hi]; got != want || execution {
					t.Fatalf("callback %q, want %q in %q", got, want, raw)
				}
			})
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
		executable := func(name string) (hit bool) {
			short(t, []byte(name), func(l contractLayout) { hit = l.facts.has(vecplan.LayoutCallbackToken) })
			raw := strings.Replace(form, "to_upper", name, 1)
			full(t, []byte(raw), func(l contractLayout) {
				lo, hi, exec := l.facts.requestFilterSpan()
				if lo < 0 || hi < lo || hi > len(raw) || raw[lo:hi] != name || exec != hit {
					t.Fatalf("name and bound callback disagree for %q", name)
				}
			})
			return
		}
		for _, name := range []string{"exec", "System", "SHELL_EXEC", "passthru"} {
			if !executable(name) || executable(name+"s") {
				t.Errorf("wrong callback boundary for %q", name)
			}
		}
	}
}
