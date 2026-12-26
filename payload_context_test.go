package secvec

import (
	"github.com/yaklang/minirehs/ragel"
	"strings"
	"testing"
)

func TestPayloadLiteralGuards(t *testing.T) {
	e := getRulesEngine()
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		check := func(raw, label string, want bool) {
			t.Helper()
			if _, err := p.ScanStream([]byte(raw), 0, summaryStreamOptions(e, len(raw)), sc); err != nil {
				t.Fatal(err)
			}
			var v PVec2x
			if got := payloadLiteral(e, sc, payloadSignals(&v), label); got != want {
				t.Errorf("literal %q got %v, want %v", raw, got, want)
			}
			v[DimPrimCmdShellMeta] = 1
			if payloadLiteral(e, sc, payloadSignals(&v), label) {
				t.Errorf("unrelated primitive suppressed on %q", raw)
			}
		}
		const ref = "/* ../../src/app.go lines[1:3,5] */"
		for _, raw := range []string{ref, "<!-- ../a/file.ts line[52] -->", "   {* ../main.rs hl[2:5] *} "} {
			check(raw, ClassPathTraversal, true)
		}
		for _, raw := range []string{
			"{* ../../lib/items.py ln[1:6] hl[2, 4:5] *}",
			"<!-- ../ui/file.ts lines[3, 5] highlight[5] -->",
			"/* ../types.go ln[2:4] */",
		} {
			check(raw, ClassPathTraversal, true)
		}
		for _, label := range []string{"ln[1:]", "hl[1, ]", "hl[1,  2]", "ln[1] ln[1]", "hl[1] hl[2]", "ln[2] hl[3] hl[4]", "ln[1:3] hl[2] extra", "hl[4] ln[2:4]", "ln[4] hl[3:1:2]"} {
			check("/* ../src/file.go "+label+" */", ClassPathTraversal, false)
		}
		for _, raw := range []string{
			ref + "x", ref + ref, ref[:len(ref)-1], ref + " %20", ref + "\\", ref + "\x00",
			strings.Replace(ref, "1:3", "1:3:7", 1), strings.Replace(ref, "3,5", "3,", 1),
			strings.Replace(ref, "1:3,5", "", 1), strings.Replace(ref, "lines", "invoke", 1),
			strings.Replace(ref, "app.go", "../next.go", 1), strings.Replace(ref, "app.go", "app", 1),
			strings.Replace(ref, "app.go", "app%2ego", 1), strings.Replace(ref, "src/", strings.Repeat("a/", 260), 1),
			"../src/app.go", "/* ../src/app.go */", "{* ../src/app.go hl[5] */", "/* ../../../app.go lines[bad] */",
			"/* ../src/app.go lines[1] *hl[2] /",
		} {
			check(raw, ClassPathTraversal, false)
		}
		const display = `<span>{{ gettext "ui.next" }}</span>`
		check(display, ClassSSTI, true)
		check(display+" {{other}}", ClassSSTI, false)
		check(display+" %7B%7B", ClassSSTI, false)
		check(display, ClassPathTraversal, false)
		const label = "[%msg:screen::item_24::short-name%]"
		check(label, ClassSuspiciousObfusc, true)
		check(label, ClassSSTI, false)
		for _, raw := range []string{
			label + "x", label + label, " " + label, label[:len(label)-1],
			"[%msg:screen%]", "[%msg:screen:::item%]", "[%msg::item%]", "[%msg:a::%]",
			"[%msg:screen::item%20name%]", "[%msg:screen::item(1)%]", "[%msg:screen::item\x00%]",
			"[%msg:screen::" + strings.Repeat("a", 65) + "%]",
		} {
			check(raw, ClassSuspiciousObfusc, false)
		}
	}
}

func TestPayloadDispositionBeforeRank(t *testing.T) {
	e := getRulesEngine()
	var w payloadCandidate
	pass := Prediction{Label: ClassBenignStructured, Credibility: .99}
	review := Prediction{Label: ClassXSS, IsAttack: true, Credibility: .68}
	evidence := segmentSummary{span: SegmentSpan{Start: 2, End: 14}, dominantChainID: int(e.ids.sqlSelectFrom), unfencedAtkScore: .55, needleRelFrom: 0, needleRelTo: 4}
	strong := evidence
	strong.unfencedAtkScore = 1
	a := segmentDecision(e, &strong, strong.span, 0, &pass)
	b := segmentDecision(e, &evidence, evidence.span, 1, &review)
	// A higher ranking, uncorroborated segment cannot displace a review.
	w.consider(e, &a, &strong, "", false, false, false, true)
	w.consider(e, &b, &evidence, "", false, false, false, false)
	w.consider(e, &a, &strong, "", false, false, false, false)
	if got := w.result; !got.Review || got.Alert || got.Evidence.Index != 1 || got.Evidence.Localized || got.Evidence.ByteEnd != 14 || got.Evidence.DominantChain != "" {
		t.Fatalf("wrong disposition or unrelated evidence: %+v", got.Evidence)
	}
	a.Prediction.AllowlistVetoed = true
	w.consider(e, &a, &strong, ClassSQLi, true, false, false, false)
	if !w.result.Review {
		t.Fatal("overrode allowlist")
	}
	a.Prediction.AllowlistVetoed = false
	w.consider(e, &a, &strong, ClassSQLi, true, false, false, false)
	w.consider(e, &b, &evidence, "", false, false, false, false)
	if got := w.result; !got.Alert || got.Review || got.Source != PayloadFromChain || !got.Evidence.Localized || got.Evidence.ByteStart != 2 || got.Evidence.ByteEnd != 6 {
		t.Fatalf("lost evidence: %+v", got.Evidence)
	}
}

func TestPayloadContextAsset(t *testing.T) {
	m, err := payloadContextModel()
	if err != nil || m == nil {
		t.Fatalf("context asset: %v", err)
	}
	if !(m.weak < m.decision && m.decision < m.high) {
		t.Fatal("invalid operating points")
	}
}

func TestReactiveLiteralChecksumContext(t *testing.T) {
	// Exercise the compiled statement grammar independent of model scores.
	for _, tc := range []struct {
		statement string
		want      bool
	}{
		{"echo crc32('sample');", true},
		{"PRINT  sha1(\"label\");", true},
		{" echo MD5 ( 'example' ) ; ", true},
		{"echo translate('label');", false},
		{"print sprintf('title');", false},
		{"echo sha1('sample')", false},
		{"format echo sha1('text');", false},
		{"echo sha1('text'); more", false},
		{"echo sha1('text');\n", false},
		{"echo crc32(value);", false},
		{"echo crc32();", false},
		{"echo crc32('');", false},
		{"echo crc32('x', 'y');", false},
		{"echo crc32('sample'); // comment", false},
		{"'echo' sha1('label');", false},
	} {
		s := newPayloadStream([]byte(tc.statement))
		if !s.next() {
			s.close()
			t.Fatal("no segment")
		}
		got := literalChecksumStatement(s.engine, s.ws.sc, &s.sum)
		if got != tc.want {
			t.Errorf("grammar %q got %t want %t", tc.statement, got, tc.want)
		}
		if got {
			for _, pred := range []Prediction{{Label: ClassCMDi, AllowlistVetoed: true, IsAttack: true, AttackProb: 1}, {Label: ClassCMDi, IsAttack: false}} {
				r := PayloadDetection{Prediction: pred}
				if err := r.checkContext(s.engine, s.ws.sc, &s.sum, &s.vector, s.pre); err != nil || r.Alert {
					t.Errorf("invalid model support yielded alert, error %v", err)
				}
			}
		}
		s.close()
	}
}
