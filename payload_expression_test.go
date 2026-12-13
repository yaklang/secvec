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

// Validate the indexed recognizers against independent whole-string
// grammars. Regular expressions are restricted to this test oracle.
func FuzzDataExpression(f *testing.F) {
	for _, s := range []string{"avg(CAST(2.25 AS REAL));", "sum_2(cast(-1 as int), cast(2 AS DOUBLE))", "x(cast(3 as date));",
		"$[1:5]", "$.series[-2:3:2]", "$[?length(@.item)>2]", "$[?count(@) == 0]", "$[?length(@.count(x))>1]"} {
		f.Add([]byte(s))
	}
	const dec = `-?[0-9]+(?:\.[0-9]+)?`
	const ty = `(?:int|integer|tinyint|smallint|bigint|float|double|real|decimal|numeric|int32|int64|float32|float64)`
	const cast = `cast\(` + dec + ` as ` + ty + `\)`
	call := regexp.MustCompile(`(?i)^[a-z][a-z0-9]*(?:_[a-z0-9]+)*\(` + cast + `(?:, ?` + cast + `)*\);?$`)
	const members = `(?:\.[a-zA-Z][a-zA-Z0-9]*)*`
	const index = `(?:0|-?[1-9][0-9]*)?`
	const slice = index + `:` + index + `(?::(?:-?[1-9][0-9]*)?)?`
	const filter = `\?(?:length|count)\(@` + members + `\) ?(?:==|!=|>=?|<=?) ?[0-9]+`
	sel := regexp.MustCompile(`^\$` + members + `\[(?:` + slice + `|` + filter + `)\]$`)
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
			if x.typedCall() && !call.Match(b) || x.selector() && (!sel.Match(b) || bytes.HasSuffix(b, []byte("[:]")) || bytes.HasSuffix(b, []byte("[::]"))) {
				t.Fatalf("unaccounted data expression %q", b)
			}
		}
	})
}
