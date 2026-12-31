package secvec

import (
	"bytes"
	"github.com/yaklang/minirehs/ragel"
	"regexp"
	"strings"
	"testing"
)

var layoutExamples = []struct{ label, text, permuted string }{
	{ClassReconScanner, "ExportFile21-208004_fr-ca.2", "ExportFile21-2fr08004_-ca.2"},
	{ClassCMDi, "report_(1).pdf", "report_(p).1df"},
	{ClassCMDi, "report(2).pdf", "report(2.)pdf"},
	{ClassCMDi, "region:West|count:987564|ratio:10.35", "region:West|count:987564|ratio:.1035"},
	{ClassSuspiciousObfusc, "filters[2]=Sports9&series[]=Summer", "filters2[]=Sports9&series[]=Summer"},
	{ClassCMDi, "total(rate(server_bytes[1h]))", "total(rate(server_bytes[h1]))"},
	{ClassCMDi, `extract(sensors_last{rack="west"}[30s])`, `extract(sensors_last{rack="west"}[3s0])`},
	{ClassCMDi, `$[?@.a=='red']`, `$[?@.a='red'=]`},
	{ClassCMDi, `$[?@.box==12]`, `$[?@.box=1=2]`},
	{ClassCMDi, `module(4.25)>=6u`, `module(4.25)>=u6`},
	{ClassCMDi, `box(31U)==-12.0`, `box(3U1)==-12.0`},
}

func TestStructuredLiteralGuards(t *testing.T) {
	read := contractScalarReader(t, false)
	for _, tc := range layoutExamples {
		var freq [256]int
		for _, b := range []byte(tc.text) {
			freq[b]++
		}
		for _, b := range []byte(tc.permuted) {
			freq[b]--
		}
		if freq != ([256]int{}) {
			t.Fatalf("unequal reference histograms for %q", tc.text)
		}
		s := read([]byte(tc.text))
		if !s.explainsLiteral(tc.label) {
			t.Fatalf("no layout for %q", tc.text)
		}
		if s.explainsLiteral(ClassXSS) {
			t.Fatal("overrode another family")
		}
		for _, change := range []func(*scalarLayoutContext){
			func(q *scalarLayoutContext) {
				q.pre.peak = 0.01
				q.vector[DimPrimTemplateExpr] = q.pre.peak
			},
			func(q *scalarLayoutContext) {
				q.pre.active = 1
				q.vector[24] = 1
			},
			func(q *scalarLayoutContext) { q.sum.hardExploit = true },
			func(q *scalarLayoutContext) { q.sum.inCodeFence = true },
			func(q *scalarLayoutContext) { q.sum.zeroChainHits = false },
			func(q *scalarLayoutContext) { q.sum.dominantChainID = 1 },
			func(q *scalarLayoutContext) { q.sum.span.Start++ },
			func(q *scalarLayoutContext) { q.vector[DimReconScannerSignal] = 0.3 },
		} {
			a := s
			change(&a)
			if a.explainsLiteral(tc.label) {
				t.Fatal("overrode a competing cue or an incomplete record")
			}
		}
		s.stats.HasDecoded = true
		if s.explainsLiteral(tc.label) {
			t.Fatal("accepted a second view")
		}
		for _, text := range []string{tc.permuted, tc.text + ";next", tc.text + "%0a", tc.text + "\x00", tc.text + " | head", tc.text + "{{value}}", tc.text + "%2520extra", "x " + tc.text, tc.text + strings.Repeat("_1", 17)} {
			if s := read([]byte(text)); s.explainsLiteral(tc.label) {
				t.Errorf("unexpected layout for %q", text)
			}
		}
	}
}

func TestComparisonRequiresTypedOperands(t *testing.T) {
	read := contractScalarReader(t, false)
	for _, text := range []string{
		`total(1)==2`, `total(1.5)=2`, `total(-1u)==3.5`, `total(1.2)==count`,
		`total(1.5)>=2 extra`, `total(size(1.5))==2`, `total(1.0)==2==3`,
		`$[?@.name=='one"]`, `$[?@.name==other]`, `$[?@.size>=42u]`,
		`$[?@.id>2||@.id<9]`, `$[?@.id==7]tail`, `$[?@.size=="a.b"]`,
	} {
		if s := read([]byte(text)); s.explainsLiteral(ClassCMDi) {
			t.Errorf("accepted ambiguous layout %q", text)
		}

	}
}

func FuzzLiteralLayout(f *testing.F) {
	for _, tc := range layoutExamples {
		f.Add([]byte(tc.text))
		f.Add([]byte(tc.permuted))
	}
	for _, x := range []string{`sum(q_total{key="active"}[1ms] anchored)`, "series(thing[5m] smoothed)", "sum(thing[11])", "ab:1|cd:3.2|ef:xx", "a()", "t[]=", "r([[1s]]))", "aa[]=[]&bb[4]=ccc"} {
		f.Add([]byte(x))
	}
	const id = `[A-Za-z][A-Za-z0-9]*`
	const name = id + `(?:_[A-Za-z0-9]+)*`
	file := regexp.MustCompile(`^` + id + `(?:[_-][a-zA-Z0-9]+)*[_ ]?\([0-9]+\)\.(?i:pdf|txt|docx?|xlsx?|pptx?|png|gif|jpe?g)$`)
	call := regexp.MustCompile(`^(?:` + name + `\()+` + name + `(?:\{` + id + `="[A-Za-z0-9]+"\})?\[[1-9][0-9]*(?:ms|[smhdwy])\](?: (?:anchored|smoothed))?\)+$`)
	record := regexp.MustCompile(`^(?:` + id + `:[A-Za-z0-9]+(?:\.[0-9]+)?\|){2,}` + id + `:[A-Za-z0-9]+(?:\.[0-9]+)?$`)
	const arg = id + `\[[0-9]*\]=[A-Za-z0-9]{4,}`
	form := regexp.MustCompile(`^` + arg + `(?:&` + arg + `)+$`)
	ident := regexp.MustCompile(`^[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+(?:\.[0-9]+)?$`)
	const op = ` ?(?:==|!=|[<>]=?) ?`
	const decimal = `-?[0-9]+(?:\.[0-9]+)?`
	const number = `(?:` + decimal + `|[0-9]+[uU])`
	filter := regexp.MustCompile(`^\$\[\?@\.` + id + op + `(?:` + decimal + `|true|false|null|"[a-zA-Z0-9]*"|'[a-zA-Z0-9]*')\]$`)
	compare := regexp.MustCompile(`^` + id + `\(` + number + `\)` + op + number + `$`)
	untyped := regexp.MustCompile(`^` + id + `\(-?[0-9]+\)` + op + `-?[0-9]+$`)
	read := contractLayoutReader(f, false, false)
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > ragel.MaxLayoutBytes || bytes.IndexByte(b, 0) >= 0 {
			return
		}
		read(t, b, func(l contractLayout) {
			if !l.compact {
				return
			}
			isFile, isRange, isRecord, isArray, isID, isComparison := l.facts.literalRoles()
			if isFile != file.Match(b) || isRange && (!call.Match(b) || bytes.Count(b, []byte{'('}) != bytes.Count(b, []byte{')'})) ||
				isRecord && !record.Match(b) || isArray && !form.Match(b) || isID && !ident.Match(b) ||
				isComparison != (filter.Match(b) || compare.Match(b) && !untyped.Match(b)) {
				t.Fatalf("unaccounted punctuation in %q", b)
			}
		})
	})
}
