package secvec

import (
	"bytes"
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
		s := newPayloadStream([]byte(tc.text))
		if !s.next() || !s.structuredLiteral(tc.label) {
			t.Fatalf("no layout for %q", tc.text)
		}
		if s.structuredLiteral(ClassXSS) {
			t.Fatal("overrode another family")
		}
		sc := s.ws.sc
		for _, change := range []func(*payloadStream){
			func(q *payloadStream) { q.pre.peak = 0.01 },
			func(q *payloadStream) { q.pre.active = 1 },
			func(q *payloadStream) { q.sum.hardExploit = true },
			func(q *payloadStream) { q.sum.inCodeFence = true },
			func(q *payloadStream) { q.sum.zeroChainHits = false },
			func(q *payloadStream) { q.sum.dominantChainID = 1 },
			func(q *payloadStream) { q.raw = q.raw[1:] },
			func(q *payloadStream) { q.vector[DimReconScannerSignal] = 0.3 },
		} {
			a := s
			change(&a)
			if a.structuredLiteral(tc.label) {
				t.Fatal("overrode a competing cue or an incomplete record")
			}
		}
		sc.Stats.HasDecoded = true
		if s.structuredLiteral(tc.label) {
			t.Fatal("accepted a second view")
		}
		s.close()
		for _, text := range []string{tc.permuted, tc.text + ";next", tc.text + "%0a", tc.text + "\x00", tc.text + " | head", tc.text + "{{value}}", tc.text + "%2520extra", "x " + tc.text, tc.text + strings.Repeat("_1", 17)} {
			b := newPayloadStream([]byte(text))
			if !b.next() || b.structuredLiteral(tc.label) {
				t.Errorf("unexpected layout for %q", text)
			}
			b.close()
		}
	}
}

func TestStructuredLiteralDetection(t *testing.T) {
	for _, load := range []func() (*Model, error){DefaultPayloadModel, DefaultPayloadModel64} {
		m, err := load()
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range layoutExamples {
			b := []byte(tc.text)
			a, err := m.DetectPayload(b)
			if err != nil || a.Alert || a.Review || a.Source != PayloadFromContext || a.Incomplete || a.ScannedBytes != len(b) || a.Risk != 0 || a.Family != "" || a.Prediction.Label != tc.label || !a.Prediction.IsAttack {
				t.Fatalf("%q: unexpected decision %+v, err %v", tc.text, a, err)
			}
			for _, mode := range []ContentMode{ContentCompact, ContentDetailed} {
				d, err := m.DetectPayloadWithViews(b, mode, func(int, ContentViews) {})
				if err != nil || d.Source != a.Source || d.Review || d.Alert || d.Incomplete || d.Prediction.AttackProb != a.Prediction.AttackProb || d.Prediction.Label != a.Prediction.Label {
					t.Fatalf("observations changed the decision for %q", tc.text)
				}
			}
		}
	}
}

func TestComparisonRequiresTypedOperands(t *testing.T) {
	for _, text := range []string{
		`total(1)==2`, `total(1.5)=2`, `total(-1u)==3.5`, `total(1.2)==count`,
		`total(1.5)>=2 extra`, `total(size(1.5))==2`, `total(1.0)==2==3`,
		`$[?@.name=='one"]`, `$[?@.name==other]`, `$[?@.size>=42u]`,
		`$[?@.id>2||@.id<9]`, `$[?@.id==7]tail`, `$[?@.size=="a.b"]`,
	} {
		s := newPayloadStream([]byte(text))
		if !s.next() || s.structuredLiteral(ClassCMDi) {
			t.Errorf("accepted ambiguous layout %q", text)
		}
		s.close()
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
		o := summaryStreamOptions(e, len(b))
		o.CollectRawLayout = true
		if _, err := e.prog.ScanStream(b, 0, o, sc); err != nil {
			t.Fatal(err)
		}
		if l := sc.RawLayout(); l != nil {
			x := literalLayout{b, l}
			if x.numberedFile() != file.Match(b) || x.rangeCall() && (!call.Match(b) || bytes.Count(b, []byte{'('}) != bytes.Count(b, []byte{')'})) ||
				x.typedRecord() && !record.Match(b) || x.arrayPairs() && !form.Match(b) || x.segmentedID() && !ident.Match(b) ||
				x.comparison() != (filter.Match(b) || compare.Match(b) && !untyped.Match(b)) {
				t.Fatalf("unaccounted punctuation in %q", b)
			}
		}
	})
}
