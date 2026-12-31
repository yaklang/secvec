package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Exercise the value reducer on isolated subexpressions. These do not
// have an outer query or the field binding needed for an alert.
func TestResultFlowScopes(t *testing.T) {
	type role struct{ read, digest bool }
	read := contractLayoutReader(t, false, true)
	const part = "(select substring(current_database(),1,2))"
	for _, tt := range []struct {
		input string
		want  role
	}{
		{"concat(chr(40)," + part + ",chr(41))", role{read: true}},
		{"concat(concat(chr(40)," + part + "),chr(41))", role{read: true}},
		{"concat(chr(40),substring(current_database(),1,2),chr(41))", role{}},
		{"concat(chr(40),(select current_database()),chr(41))", role{}},
		{"concat(chr(40),(select substring(title,1,2)),chr(41))", role{}},
		{"concat(chr(40),plain,chr(41)," + part + ")", role{}},
		{"concat(" + part + ",chr(40),chr(41))", role{}},
		{"concat(chr(40)," + part + ",other,chr(41))", role{}},
		{"concat(chr(40)," + part + ",chr(41)", role{}},
		{"concat(chr(40),'" + part + "',chr(41))", role{}},
		{"concat(0x1234,md5(7),0x5678)", role{digest: true}},
		{"concat(0x1234,md5(name),0x5678)", role{}},
		{"concat(0x1234,md5(7),0xnothex)", role{}},
		{"concat(0x1234,md5(7),other,0x5678)", role{}},
		{"concat(0x1234," + strings.Repeat("(", 15) + "md5(7)" + strings.Repeat(")", 15) + ",0x5678)", role{}},
	} {
		read(t, []byte(tt.input), func(l contractLayout) {
			if l.runs == 0 {
				t.Fatalf("missing run index for %q", tt.input)
			}
			read, digest := l.facts.resultFlowRoles()
			got := role{read, digest}
			if got != tt.want {
				t.Errorf("%s got %+v, want %+v", tt.input, got, tt.want)
			}
		})
		contractBehavior(t, []byte(tt.input), func(s *contractInterval) {
			if r := s.candidate(PayloadDetection{}); r.Source == PayloadFromBehavior || r.Alert {
				t.Errorf("unbound expression %q", tt.input)
			}
		})
	}
}

func TestResultFlowArgument(t *testing.T) {
	// Bind the argument, the projected variable and the alias. The
	// synthetic fragment has no enclosing procedure or declaration.
	const value = "%40item%20SELECT%20%40item%20AS%20item%20INTO%20results%20END%20--"
	const key = "page=2&view_name="
	const tail = "&page_size=10"
	check := func(raw string, want bool) {
		t.Helper()
		contractBehavior(t, []byte(raw), func(s *contractInterval) {
			r := s.candidate(PayloadDetection{})
			if got := r.Source == PayloadFromBehavior; got != want || got != r.Alert {
				t.Fatalf("binding %v for %q", got, raw)
			}
			if want {
				e := r.Evidence
				if !r.Alert || r.Review || r.Family != ClassSQLi || !e.Localized || !e.Decoded || e.ByteStart != len(key) || e.ByteEnd != len(key)+len(value) {
					t.Errorf("wrong projection span %+v", e)
				}
			}
		})
	}
	check(key+value+tail, true)
	check(key+value, true)
	for _, s := range []string{
		value, "view%3D" + value, "page=2%26view=" + value, key + value + "%26other=data",
		key + strings.Replace(value, "item", "other", 1),
		key + strings.Replace(value, "AS%20item", "AS%20other", 1),
		key + strings.Replace(value, "INTO", "FROM", 1),
		key + strings.Replace(value, "INTO%20results", "INTO", 1),
		key + strings.Replace(value, "%20AS", "&mode=AS", 1),
		key + strings.TrimSuffix(value, "--"), key + value + "notes",
		"view=select%20item%20as%20item%20into%20results",
		"v=(select%20avg(total)%20from%20sales)",
		"(select concat(chr(40),(select substring(title,1,2)),chr(41)))",
		"(select concat(chr(40),(select current_database()),chr(41)))",
		"Example: (select concat(chr(40),(select substring(current_database(),1,2)),chr(41)))",
	} {
		check(s, false)
	}
}

func FuzzResultFlow(f *testing.F) {
	for _, s := range []string{
		"view_id=2&name=report",
		"view_name=@tag select @tag as tag into reports --",
		"(select concat(chr(40),(select substring(title,1,2)),chr(41)))",
		"list[]=12%20and%20(select%20count(1))",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 3*ragel.MaxLayoutBytes {
			return
		}
		contractBehavior(t, b, func(s *contractInterval) {
			d := s.candidate(PayloadDetection{})
			if d.Source == PayloadFromBehavior {
				e := d.Evidence
				if !d.Alert || d.Review || d.Family != ClassSQLi || e.ByteStart < 0 || e.ByteEnd <= e.ByteStart || e.ByteEnd > len(b) ||
					e.ByteStart > 0 && b[e.ByteStart-1] != '=' || e.ByteEnd < len(b) && b[e.ByteEnd] != '&' || e.Decoded && !s.z.stats.HasDecoded {
					t.Fatalf("invalid projection span for %d bytes: %+v", len(b), e)
				}
			}
		})
	})
}
