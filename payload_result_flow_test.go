package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Exercise the value reducer on isolated subexpressions. These do not
// have an outer query or the field binding needed for an alert.
func TestResultFlowScopes(t *testing.T) {
	const part = "(select substring(current_database(),1,2))"
	for _, tt := range []struct {
		input string
		want  resultRole
	}{
		{"concat(chr(40)," + part + ",chr(41))", enclosedRead},
		{"concat(concat(chr(40)," + part + "),chr(41))", enclosedRead},
		{"concat(chr(40),substring(current_database(),1,2),chr(41))", 0},
		{"concat(chr(40),(select current_database()),chr(41))", 0},
		{"concat(chr(40),(select substring(title,1,2)),chr(41))", 0},
		{"concat(chr(40),plain,chr(41)," + part + ")", 0},
		{"concat(" + part + ",chr(40),chr(41))", 0},
		{"concat(chr(40)," + part + ",other,chr(41))", 0},
		{"concat(chr(40)," + part + ",chr(41)", 0},
		{"concat(chr(40),'" + part + "',chr(41))", 0},
		{"concat(0x1234,md5(7),0x5678)", enclosedDigest},
		{"concat(0x1234,md5(name),0x5678)", 0},
		{"concat(0x1234,md5(7),0xnothex)", 0},
		{"concat(0x1234,md5(7),other,0x5678)", 0},
		{"concat(0x1234," + strings.Repeat("(", 15) + "md5(7)" + strings.Repeat(")", 15) + ",0x5678)", 0},
	} {
		s := newPayloadStream([]byte(tt.input))
		if !s.next() {
			t.Fatal(s.err)
		}
		a := argumentLayout{s.bytes, s.ws.sc.TrackRuns(ragel.TrackRaw)}
		if a.runs.Len() == 0 {
			t.Fatalf("missing run index for %q", tt.input)
		}
		got, _ := a.resultFlow(0)
		if got != tt.want {
			t.Errorf("%s got %d, want %d", tt.input, got, tt.want)
		}
		r := PayloadDetection{}
		if s.resultWitness(&r) {
			t.Errorf("unbound expression %q", tt.input)
		}
		s.close()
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
		s := newPayloadStream([]byte(raw))
		defer s.close()
		if !s.next() {
			t.Fatal(s.err)
		}
		r := PayloadDetection{}
		if got := s.resultWitness(&r); got != want {
			t.Fatalf("binding %v for %q", got, raw)
		}
		if want {
			e := r.Evidence
			if !r.Alert || r.Review || r.Family != ClassSQLi || !e.Localized || !e.Decoded || e.ByteStart != len(key) || e.ByteEnd != len(key)+len(value) {
				t.Errorf("wrong projection span %+v", e)
			}
		}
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
		s := newPayloadStream(b)
		defer s.close()
		if !s.next() {
			t.Fatal(s.err)
		}
		d := PayloadDetection{}
		if s.resultWitness(&d) {
			e := d.Evidence
			if !d.Alert || d.Review || d.Family != ClassSQLi || e.ByteStart < 0 || e.ByteEnd <= e.ByteStart || e.ByteEnd > len(b) ||
				e.ByteStart > 0 && b[e.ByteStart-1] != '=' || e.ByteEnd < len(b) && b[e.ByteEnd] != '&' || e.Decoded && !s.ws.sc.Stats.HasDecoded {
				t.Fatalf("invalid projection span for %d bytes: %+v", len(b), e)
			}
		}
	})
}
