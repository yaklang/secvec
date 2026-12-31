package secvec

import (
	"bytes"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func TestComputedProjection(t *testing.T) {
	read := contractLayoutReader(t, false, true)
	for _, tc := range []struct {
		text string
		ok   bool
	}{
		{"SELECT ROUND(avg(amount), 2)", true},
		{"select coalesce(cast(amount as real), -0.23)", true},
		{"SELECT min(round(item_1,1))", true},
		{"SELECT sum(amount) FROM sales", false},
		{"select lower(user_name);", false},
		{"select lower(user_name) AS name", false},
		{"select cast(amount as text)", false},
		{"select fn(cast(amount as int))", false},
		{"select round(fn(amount))", false},
		{"select sum(round(sum(amount), 1))", false},
		{"select coalesce(avg(amount), max(amount))", false},
		{"select count(*)", false},
		{"select min(item.amount)", false},
		{"select min('x')", false},
		{"select min([x])", false},
		{"select array()", false},
		{"select lower(item) suffix", false},
		{"select abs(abs(abs(abs(abs(x)))))", false},
	} {
		read(t, []byte(tc.text), func(l contractLayout) {
			if l.runs == 0 {
				t.Fatalf("missing test index for %q", tc.text)
			}
			if got, _ := l.facts.dataRoles(); got != tc.ok {
				t.Errorf("computed projection of %q = %v", tc.text, got)
			}
		})
	}
}

func TestEscapedMeasurementEvidence(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"SELECT avg(volume)", "select cast(price as bigint)"} {
		raw := projectionEscape(text, true)
		saved := bytes.Clone(raw)
		contractBehavior(t, raw, func(s *contractInterval) {
			if !s.z.seed.sum.hardExploit || !s.escaped(t, m) {
				t.Fatalf("did not explain representation of %q", text)
			}
			original := s.vector[DimPrimTemplateExpr]
			s.vector[DimPrimTemplateExpr] = 1
			s.pre.active |= 1 << (DimPrimTemplateExpr - 24)
			if s.escaped(t, m) {
				t.Error("ignored independent evidence")
			}
			s.vector[DimPrimTemplateExpr] = original
			s.pre.active &^= 1 << (DimPrimTemplateExpr - 24)
			s.z.stats.JSONASCIIEscapes--
			if s.escaped(t, m) {
				t.Error("accepted a partially explained source")
			}
		})
		got, err := m.DetectPayload(raw)
		if err != nil || !bytes.Equal(raw, saved) || got.Alert || got.Review || got.Incomplete || got.Risk != 0 ||
			got.Source != PayloadFromContext || !got.Prediction.IsAttack || got.Prediction.Label != ClassSuspiciousObfusc ||
			got.ScannedBytes != len(raw) {
			t.Fatalf("decision, original classifier or coverage changed: %+v %v", got, err)
		}
	}
	for _, text := range []string{"select opaque(x)", "select round(avg(z), 2) extra", "select avg(x);", "select avg(a/b)", "select coalesce(fn(x), 1)"} {
		contractBehavior(t, projectionEscape(text, true), func(s *contractInterval) {
			if s.escaped(t, m) {
				t.Errorf("unverified dense escape %q", text)
			}
		})
	}
}

func TestColumnTransform(t *testing.T) {
	scalar := contractScalarReader(t, false)
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ text, family string }{
		{"length(name)", ClassCMDi},
		{"lower(name)", ClassCodeWebShell},
		{"upper(shipping_address)", ClassOpenRedirect},
	} {
		b := []byte(tc.text)
		d, err := m.DetectPayload(b)
		if err != nil || d.Alert || d.Review || d.Incomplete || d.Family != "" || d.Risk != 0 ||
			d.Evidence.Localized || d.ScannedBytes != len(b) || d.Source != PayloadFromContext ||
			!d.Prediction.IsAttack || d.Prediction.Label != tc.family {
			t.Errorf("%s: %+v, %v", tc.text, d, err)
		}
		s := scalar(b)
		if !s.explainsLiteral(tc.family) || s.explainsLiteral(ClassSQLi) {
			t.Errorf("wrong family for %s", tc.text)
		}
		s.pre.peak = .01
		s.vector[DimPrimTemplateExpr] = s.pre.peak
		if s.explainsLiteral(tc.family) {
			t.Errorf("ignored independent primitive in %s", tc.text)
		}
	}
	for _, text := range []string{
		"unknown(name)", "length()", "length(100)", "length($item)", "length('name')",
		"length(name)end", "length(name);", "length(name,other)", "length(lower(name))",
		"length(user.name)", "item.length(name)", "length(name/**/)", "length(name_)",
		"length(name__x)", "length(na+me)", "length(na\x00me)", "length%28name%29",
	} {
		s := scalar([]byte(text))
		if s.explainsLiteral(ClassCodeWebShell) || s.explainsLiteral(ClassOpenRedirect) {
			t.Errorf("accepted unrelated syntax %q", text)
		}
	}
}

func TestClosedDataCall(t *testing.T) {
	scalar := contractScalarReader(t, true)
	read := contractLayoutReader(t, false, true)
	for _, text := range []string{
		"avg(values.cost);", "ARRAY(1, -2, 3.5);", "coalesce(array(), array(1));",
		"approx_percentile(cast(samples.t AS DOUBLE), [0.2, 0.3, 0.35]);",
		"date_trunc('hour', timestamp('2014-04-10 01:02:03'));", "lower(trim(label));",
	} {
		s := scalar([]byte(text))
		if !s.explainsLiteral(ClassCMDi) || s.explainsLiteral(ClassSQLi) || s.explainsLiteral(ClassCodeWebShell) {
			t.Errorf("unexpected family or data scope for %q", text)
		}
		s.pre.peak = .01
		s.vector[DimPrimTemplateExpr] = s.pre.peak
		if s.explainsLiteral(ClassCMDi) {
			t.Error("covered a weak primitive")
		}
	}
	for _, text := range []string{
		"avg();", "avg(item);x", "avg(item);;", "avg(x,);", "avg(x);avg(y);", "avg(.val);",
		"avg(q..v);", "avg(avg(x)y);", "avg(a.b.c);", "avg(cast(x as text));", "avg(cast( AS int));",
		"avg([1,2));", "avg([1, 2 3]);", "avg(--1);", "avg(-1.2x);", "avg(nested(5));", "custom(2);",
		"avg('relative/path');", "avg('text;');", "avg('first--last');", "avg('word''word');", "avg(x+y);",
		"sum(1);code(2);", "pkg.avg(2);", "Array([,]);", "sum(cast(1 as int) as y);",
		"avg(avg(avg(avg(avg(0)))));", "avg(" + strings.Repeat("x,", ragel.MaxRunSeparators) + "y);",
	} {
		read(t, []byte(text), func(l contractLayout) {
			if _, closed := l.facts.dataRoles(); closed {
				t.Errorf("accepted %q", text)
			}
		})
	}
}

func FuzzClosedDataCall(f *testing.F) {
	for _, s := range []string{
		"avg(x);", "avg(a.a);", "a(1);", "avg(-1, .0);", "coalesce(array(),array(0));", "MAX(cast(t.v AS int));",
		"min(max(1.2,34), [0.3,0.6]);", "round(cast(3 as float),1);", "sum(1);sum(2);",
		"avg('2010-10-15');", "max(cast(cast(a as real) as float));", "avg([0,1]);", "avg(trunc(x));", "avg(avg(avg(avg(0))));",
		"max(CAST(a\xd4 AS int));",
	} {
		f.Add([]byte(s))
	}
	fuzzDataLayout(f, false)
}

func FuzzComputedProjection(f *testing.F) {
	for _, s := range []string{
		"SELECT sum(amount)", "select cast(price as bigint)", "SELECT ROUND(avg(amount), 2)",
		"select coalesce(avg(x), max(y))", "select array()", "select avg(a.b)", "select sum(x);",
		"SELECT min([item])", "select max(cast(cast(a as real) as float))", "select avg('name')",
		"select avg(a\xd4)", "select cast(round(-2.4) as real)", "select min(x) suffix",
	} {
		f.Add([]byte(s))
	}
	fuzzDataLayout(f, true)
}

func fuzzDataLayout(f *testing.F, projection bool) {
	// A separate text grammar checks the indexed cursor. Match from
	// outside in, splitting only at commas outside lists and calls.
	const name = `[A-Za-z][A-Za-z0-9]*(?:_[A-Za-z0-9]+)*`
	scalar := regexp.MustCompile(`^(?:-?[0-9]+(?:\.[0-9]+)?|` + name + `(?:\.` + name + `)?|'[A-Za-z0-9]+(?:[. :_-][A-Za-z0-9]+)*')$`)
	if projection {
		scalar = regexp.MustCompile(`^(?:-?[0-9]+(?:\.[0-9]+)?|` + name + `)$`)
	}
	call := regexp.MustCompile(`^(` + name + `)\((.*)\)$`)
	read := contractLayoutReader(f, false, true)
	numericTypes, operations, reductionsList := vecplan.DataVocabulary()
	var accept func(string, int, *int) bool
	accept = func(text string, depth int, reductions *int) bool {
		// The grammar contains only ASCII terminals. Case folding
		// arbitrary bytes can change lengths and invalidate offsets.
		if depth > 4 || len(text) == 0 || strings.IndexFunc(text, func(r rune) bool { return r > 127 }) >= 0 {
			return false
		}
		if depth > 0 && scalar.MatchString(text) {
			return true
		}
		var args string
		if !projection && depth > 0 && strings.HasPrefix(text, "[") && strings.HasSuffix(text, "]") {
			args = text[1 : len(text)-1]
		} else {
			c := call.FindStringSubmatch(text)
			if c == nil {
				return false
			}
			fn := strings.ToLower(c[1])
			args = c[2]
			if (depth > 0 || projection) && fn == "cast" {
				i := strings.LastIndex(strings.ToLower(args), " as ")
				return i > 0 && slices.Contains(numericTypes, strings.ToLower(args[i+4:])) && accept(args[:i], depth+1, reductions)
			}
			if !projection && depth > 0 && fn == "array" && args == "" {
				return true
			}
			if !slices.Contains(operations, fn) {
				return false
			}
			if projection && slices.Contains(reductionsList, fn) {
				*reductions++
				if *reductions > 1 {
					return false
				}
			}
		}
		nesting, a := 0, 0
		for i, r := range args {
			switch r {
			case '(', '[':
				nesting++
			case ')', ']':
				nesting--
			case ',':
				if nesting == 0 {
					if !accept(args[a:i], depth+1, reductions) {
						return false
					}
					a = i + 1
					if a < len(args) && args[a] == ' ' {
						a++
					}
				}
			}
		}
		return nesting == 0 && accept(args[a:], depth+1, reductions)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > ragel.MaxLayoutBytes {
			return
		}
		read(t, b, func(l contractLayout) {
			if l.runs == 0 {
				return
			}
			computed, closed := l.facts.dataRoles()

			if len(numericTypes) == 0 || len(operations) == 0 || len(reductionsList) == 0 {
				t.Fatal("incomplete data grammar vocabulary")
			}
			var got, want bool
			reductions := 0
			if projection {
				got = computed
				want = len(b) > 7 && strings.EqualFold(string(b[:7]), "select ") && accept(string(b[7:]), 0, &reductions)
			} else {
				got = closed
				want = b[len(b)-1] == ';' && accept(string(b[:len(b)-1]), 0, &reductions)
			}
			if got != want {
				t.Fatalf("indexed=%t text=%t for %q", got, want, b)
			}
		})
	})
}
