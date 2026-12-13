package secvec

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
)

func TestDataExpressionScope(t *testing.T) {
	valid := []string{
		"mean(CAST(1.25 AS REAL));",
		"row_total(CAST(1 AS int), CAST(2 AS DOUBLE));",
		"median(cast(-7 as int64))",
		"mean(cast(8.25 AS decfloat));", "total(CAST(8 AS BIGNUMERIC), CAST(9 AS NUMERIC));",
		"percentile(events.latency, 0.9);", "measure(CAST(series.v AS DOUBLE), -1);",
		"$[0:4]", "$.items.list[-3::2]", "$[?length(@.label)>2]", "$[?count(@) == 2]",
	}
	for _, text := range valid {
		s := newPayloadStream([]byte(text))
		if !s.next() || !s.structuredLiteral(ClassCMDi) || s.structuredLiteral(ClassSQLi) || s.structuredLiteral(ClassNoSQLiLDAPi) {
			t.Errorf("unexplained data expression %q", text)
		}
		s.close()
	}
	for _, text := range []string{
		"mean(CAST(1 AS real));other()", "mean(CAST(1 AS real)));", "mean(CAST(() AS real))", "mean(CAST(1 AS real)+2)",
		"mean(CAST(1.25 AS unknown));", "mean(1.25)", "mean(cast('1' as int))", "mean(cast(1u as int))",
		"sum(CAST(1 AS INT),,CAST(2 AS int))", "x;sum(cast(1 as int))", "sum(CAST(1 AS REAL));;",
		"mean(CAST(1 AS INT))x;", "mean(CAST(1 AS INT) as y)", "sum(CAST(1 AS INT) )",
		"measure(List.k, 2)", "measure(List.k, 2);other();", "measure(List.k(), 3);",
		"measure(List..k, 0);", "measure(.k, 9);", "obj.measure(List.k, 2);",
		"measure(List.k, -4u);", "measure(List.k, 5u);", "measure(List.k, 1.2.3);",
		"measure(cast(x.v as bogus), 1);", "measure(cast(x.v as int)x, 1);",
		"measure(x.v, 'n');", "measure(x.v , 7);", "measure(x.v, 7)note;",
		"$[:]", "$[::]", "$[00:2]", "$[-0:3]", "$[3:4:0]", "$[1:2:3:4]", "$[1:5].x", "$.a..x[0:4]",
		"$[?size(@)>0]", "$a[0:1]", "$[?length(@.items)=1]", "$[?length(@)>2extra]", "$[?count(@.items)>0||@]",
		"$[?count(@.items)>0]more", "$[?count(@.items())>0]", "$[?count(@)>0][0:2]",
		"$" + strings.Repeat(".x", 18) + "[0:1]",
	} {
		s := newPayloadStream([]byte(text))
		if !s.next() || s.structuredLiteral(ClassCMDi) {
			t.Errorf("ambiguous expression %q", text)
		}
		s.close()
	}
}

func TestIndexedMemberFilter(t *testing.T) {
	for _, text := range []string{
		"$[?@.title]", "$[?! (@.end >= @.start)]", "$[?\r(@.a)\t]", "$[?@.used\n<@.limit]",
		"$[?count( @.* )==2]", "$[?length(@.item\t.name) > 0]", "$[?count(@) != 4]",
	} {
		s := newPayloadStream([]byte(text))
		if !s.next() || !s.structuredLiteral(ClassCMDi) || !s.structuredLiteral(ClassCRLF) ||
			s.structuredLiteral(ClassNoSQLiLDAPi) || s.structuredLiteral(ClassSQLi) {
			t.Errorf("wrong filter scope for %q", text)
		}
		s.close()
	}
	// One extra space exceeds the fixed index. Keep the original
	// classification even though the expression is syntactically valid.
	over := newPayloadStream([]byte("$[? ! (@.end >= @.start)]"))
	if !over.next() || over.ws.sc.RawLayout() != nil || over.structuredLiteral(ClassCMDi) {
		t.Error("accepted a partial punctuation index")
	}
	over.close()
	for _, text := range []string{
		"$[?@]", "$[?(@.x]", "$[?(@.x))]", "$[?@.x junk]", "$[?@.x.a]", "$[?@.x> @ .y]",
		"$[?@.x<@.*]", "$[?@.x!!@.y]", "$[?@.x! =@.y]", "$[?@.x=@.y]", "$[?@.a\nfield:thing]",
		"$[?!@.x<=@.y]", "$[?length(@.*)>1]", "$[?count (@.*)==2]", "$[?count(@.*)==01]",
		"$[?count(@.*)==2more]", "$[?count(@.*)]", "$[?count(@.*.n)==2]", "$[?@.x]tail",
		"$[?@.x][?@.y]", "$[? @.x\\t]", "$[?@.a + @.b]", "$[?count(@.x;@.y)>0]",
	} {
		s := newPayloadStream([]byte(text))
		if s.next() {
			if l := s.ws.sc.RawLayout(); l != nil && (literalLayout{s.bytes, l}).memberFilter() {
				t.Errorf("unexpected filter %q", text)
			}
		}
		s.close()
	}
}

// Validate the indexed recognizers against independent whole-string
// grammars. Regular expressions are restricted to this test oracle.
func FuzzDataExpression(f *testing.F) {
	for _, s := range []string{"avg(CAST(2.25 AS REAL));", "sum_2(cast(-1 as int), cast(2 AS DOUBLE))", "x(cast(3 as date));",
		"$[!@.x]", "$[?!( @.a>=@.b )]", "$[?@.foo\t<@.bar]", "$[?count(@.*) == 2]", "$[?length(@.a\n.b) > 0]",
		"$[1:5]", "$.series[-2:3:2]", "$[?length(@.item)>2]", "$[?count(@) == 0]", "$[?length(@.count(x))>1]"} {
		f.Add([]byte(s))
	}
	const dec = `-?[0-9]+(?:\.[0-9]+)?`
	const ty = `(?:int|integer|u?(?:tiny|small|big)int|float|double|real|decimal|(?:big)?numeric|decfloat|u?int(?:8|16|32|64)|float32|float64)`
	const cast = `cast\(` + dec + ` as ` + ty + `\)`
	const ident = `[a-z][a-z0-9]*(?:_[a-z0-9]+)*`
	const col = ident + `\.` + ident
	call := regexp.MustCompile(`(?i)^` + ident + `\(` + cast + `(?:, ?` + cast + `)*\);?$`)
	column := regexp.MustCompile(`(?i)^` + ident + `\((?:` + col + `|cast\(` + col + ` as ` + ty + `\)), ?` + dec + `\);$`)
	f.Add([]byte("stddev(series.score, 2);"))
	f.Add([]byte("moving_avg(CAST(t.k AS REAL), -0.5);"))
	const members = `(?:\.[a-zA-Z][a-zA-Z0-9]*)*`
	const index = `(?:0|-?[1-9][0-9]*)?`
	const slice = index + `:` + index + `(?::(?:-?[1-9][0-9]*)?)?`
	const filter = `\?(?:length|count)\(@` + members + `\) ?(?:==|!=|>=?|<=?) ?[0-9]+`
	sel := regexp.MustCompile(`^\$` + members + `\[(?:` + slice + `|` + filter + `)\]$`)
	const ws = `[ \t\r\n]*`
	const member = `@\.[A-Za-z][A-Za-z0-9]*`
	const op = ws + `(?:==|!=|>=?|<=?)` + ws
	const path = `@(?:` + ws + `\.[A-Za-z][A-Za-z0-9]*)*`
	const measure = `(?:length\(` + ws + path + `|count\(` + ws + path + `(?:` + ws + `\.\*)?)` + ws + `\)` + op + `(?:0|[1-9][0-9]*)`
	const pred = `(?:` + member + `(?:` + op + member + `)?|` + measure + `)`
	const not = `(?:!` + ws + `)?`
	memberTest := regexp.MustCompile(`^\$\[` + ws + `\?` + ws + `(?:` + pred + `|` + not + member + `|` + not + `\(` + ws + pred + ws + `\))` + ws + `\]$`)
	e := getRulesEngine()
	sc, err := e.prog.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { sc.Close() })
	f.Fuzz(func(t *testing.T, b []byte) {
		if !indexLiteral(b) || bytes.IndexByte(b, 0) >= 0 {
			return
		}
		opts := summaryStreamOptions(e, len(b))
		opts.CollectRawLayout = true
		if _, err := e.prog.ScanStream(b, 0, opts, sc); err != nil {
			t.Fatal(err)
		}
		if l := sc.RawLayout(); l != nil {
			x := literalLayout{b, l}
			if x.typedCall() && !call.Match(b) || x.columnCall() && !column.Match(b) || x.selector() && (!sel.Match(b) || bytes.HasSuffix(b, []byte("[:]")) || bytes.HasSuffix(b, []byte("[::]"))) ||
				x.memberFilter() && !memberTest.Match(b) {
				t.Fatalf("unaccounted data expression %q", b)
			}
		}
	})
}
