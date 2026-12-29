//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
)

func TestColdGateTrackProjections(t *testing.T) {
	rs, err := getRulesEngine().prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	var skipped, parsed, decoded int
	cases := []string{
		"blue.green?shade=light", "days + nights", "folder/a.b", "map%2Eblue%3Fby%3Dname",
		"m$(color blue).txt", " path$(color blue).txt", "paper.%e2%80%8btxt", "paper.\\u200btxt",
		"blue%20sky.txt", "a.b. ", " café.txt", "http://a.example/one?two=3",
		" <node/> ", "<?xml", "a:0:{}", "O:3:\"abc\"", "!!value", "cabc\ndef", "ac ed 00 05",
		"marker: \x01\x02", strings.Repeat(" ", 8192) + "YWJjZGVm",
		"Alpha;1|Blue;2", "blue--red", "blue..red", "Blue/Red", "sky%2f%2fBlue", "http/1.1",
		"eyJblue.green", "PDcream", "ro0aalpha", "cp folder", "dict:blue", "data:blue",
		"query { blue }", "query {__blue}", "{ shade -- }", "query%20%7B%20blue%20%7D",
		`{"a":1}`, `{"ab":"a/b"}`, `["one","two"]`, `["a;b"]`, `[true]`, "{   }", `{"a":"20%"}`,
		"%7B%22a%22%3A1%7D", "sky%2Eblue", "blue.note%20", "blue%25green.note", "x.y%7c.z",
		"coat.blue%ef%bc%8enote", "coat.blue%22%3bfilename%3dgreen.note", "a.b%bf%27.c",
		"constructor.prototype", "prototype.pollut", "class.module.classloader", ".__proto__",
		"Javax.Naming.InitialContext", "java.lang.runtime", "scriptenginemanager", "javax.el.elprocessor",
		"java.lang.string", "system.string", "invokertransformer", "objectdataprovider",
		`\x24{`, `\u0024{`, "${env:", "#{t(java.",
	}
	for _, pat := range encodedFilenamePatterns {
		cases = append(cases, "blue."+pat.lit+"txt")
	}
	for _, s := range cases {
		seen := false
		if err := rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			seen = true
			st := out.BorrowStats()
			if st == nil {
				t.Fatalf("missing stats for width %d", len(s))
			}
			for _, tr := range []ragel.TrackKind{ragel.TrackRaw, ragel.TrackDecoded} {
				n := out.Length(tr)
				if n < 5 {
					continue
				}
				trim, mask, v := &st.RawTrim, &st.RawByteMask, ragel.ViewSpec{Kind: ragel.ViewRaw}
				if tr == ragel.TrackDecoded {
					decoded++
					trim, mask, v.Kind = &st.NormTrim, &st.NormByteMask, ragel.ViewDecoded
				}
				checkColdProjection(t, out, tr, st, v, mask, s)
				cg, cgOK := outColdGateBits(out, tr)
				if needWireContainer(n, trim, mask, tr, st, false, false, cg, cgOK, 0) {
					parsed++
				} else {
					skipped++
					wf, ok := out.EvalWireFormat(tr, httpWireFormatPlan, false)
					if !ok || wf.Formats != 0 || wf.JWS.ValidStructure || wf.MaskHits != [ragel.WireFormatMaxMasks][2]uint64{} {
						t.Fatalf("missed wire facts on track %v for %.60q", tr, s)
					}
				}
				full, ok := out.EvalPathName(v, httpPathNameSpec)
				if !ok {
					continue
				}
				if mask[0]&(1<<' '|1<<'&'|1<<'?') == 0 && !possibleColdPath(out, tr, st, mask, trim) &&
					(full.HasSubExpr && full.SubExprWordBits != 0 || isUploadFilenameAttackLoc(full, false, false) ||
						out.Width() >= 200 && full.SafeStemChars && !full.HasSchemeSep && full.LastExtBits&fieldplan.ExtExec != 0) {
					t.Fatalf("missed path facts on track %v for %.60q", tr, s)
				}
				if full.HasSubExpr && !possiblePathSubExpr(mask, trim) {
					t.Fatalf("missed substitution on track %v for %.60q", tr, s)
				}
				fast, ok := out.EvalPathName(v, coldPathSpec(mask, false, false))
				if !ok || fast.HasSubExpr != full.HasSubExpr || fast.SubExprWordBits != full.SubExprWordBits ||
					isUploadFilenameAttackLoc(fast, false, false) != isUploadFilenameAttackLoc(full, false, false) ||
					isUploadFilenameAttackLoc(fast, false, true) != isUploadFilenameAttackLoc(full, false, true) {
					t.Fatalf("path projection mismatch on track %v for %.60q", tr, s)
				}
			}
		}); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Push(0, []byte(s)); err != nil {
			t.Fatal(err)
		}
		if _, err := rs.Finish(); err != nil {
			t.Fatal(err)
		}
		if !seen {
			t.Fatalf("missing output for %.60q", s)
		}
	}
	if skipped == 0 || parsed == 0 || decoded == 0 {
		t.Fatalf("insufficient coverage: skipped=%d parsed=%d decoded=%d", skipped, parsed, decoded)
	}
}

// Compare negative proofs with the full consumers on both committed tracks.
func checkColdProjection(t *testing.T, out ragel.RegionOutput, tr ragel.TrackKind, st *ragel.StreamStats, v ragel.ViewSpec, m *[4]uint64, s string) {
	t.Helper()
	n := out.Length(tr)
	if full, ok := out.EvalTextView(v, selectionProjected, nil, nil, nil); ok && outSelectionSyntax(out, tr) != uint8(full.Forms&7) {
		t.Fatalf("selection mismatch on %v for %.60q", tr, s)
	}
	if outDisplayField(out, tr, m, false) {
		f, ok := out.EvalTextView(v, displayText, nil, nil, nil)
		if !ok || f.Status != 0 || f.Classes&(textBinary|textScheme|textRepeated) != 0 ||
			f.Bytes >= 4 && f.Classes&textEnvelope != 0 || f.Bytes >= 6 && f.Classes&textCommand != 0 ||
			maskHas(m, '.') && f.Classes&textKeyPart != 0 {
			t.Fatalf("missed display veto on %v for %.60q", tr, s)
		}
	}
	if r, ok := out.EvalRecordView(v, fieldRecordPlans[1], nil); ok && r.AcceptedProfiles != 0 && !possibleRecordForm(st, tr == ragel.TrackDecoded) {
		t.Fatalf("missed record on %v for %.60q", tr, s)
	}
	v.MaxBytes = 16384
	union, _ := out.MatchViewMask(v, fieldWireGateMask)
	for bit, plan := range []*ragel.LiteralMask{httpWireKeyJavaDanger, httpWireKeyJavaBenign, httpWireKeyDotNetDanger, httpWireKeyDotNetBenign} {
		hit, _ := out.MatchViewMask(v, plan)
		if (hit[0] != 0) != (union[0]&(1<<bit) != 0) {
			t.Fatalf("key mask %d mismatch on %v for %.60q", bit, tr, s)
		}
	}
	if f, _ := out.MatchViewMask(v, httpWireProtoFactoryMask); f[0] != 0 && !possibleWireFactory(out, tr, n) {
		t.Fatalf("missed factory on %v for %.60q", tr, s)
	}
	if f, _ := out.MatchViewMask(v, httpWireExprMask); (f[0]&2 != 0) != (union[0]&(1<<wfGateYAMLExpr1) != 0) || f[0]&2 != 0 && !possibleWireExpression(out, tr, n, m) {
		t.Fatalf("expression mismatch on %v for %.60q", tr, s)
	}
}
