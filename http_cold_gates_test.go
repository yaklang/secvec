//go:build minirehs_regions

package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/internal/fieldplan"
	"github.com/yaklang/secvec/vecplan"
)

func TestColdGateTrackProjections(t *testing.T) {
	rs, err := getRulesEngine().prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	// Independent offline reference for the track spelling. No input or
	// mutable lane is available to either production admission decision.
	reference, err := getRulesEngine().prog.NewScratch()
	if err != nil {
		t.Fatal(err)
	}
	defer reference.Close()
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
				n := out.Meta().Length(tr)
				if n < 5 {
					continue
				}
				trim, mask, v := &st.RawTrim, &st.RawByteMask, ragel.ViewSpec{Kind: ragel.ViewRaw}
				if tr == ragel.TrackDecoded {
					decoded++
					trim, mask, v.Kind = &st.NormTrim, &st.NormByteMask, ragel.ViewDecoded
				}
				view := []byte(s)
				if tr == ragel.TrackDecoded {
					if _, e := getRulesEngine().prog.ScanStream(view, 0, opts, reference); e != nil {
						t.Fatal(e)
					}
					view = reference.NormBytes()
				}
				if len(view) != n {
					t.Fatal("track width")
				}
				checkColdProjection(t, out, tr, st, v, mask, s, view)
				cg, cgOK := outColdGateBits(out, tr)
				if needWireContainer(n, trim, mask, tr, st, false, false, cg, cgOK, 0) {
					parsed++
				} else {
					skipped++
					z, ok := httpWireFormatPlan.Containers(out, v)
					wf := z.Facts
					if !ok || wf.Formats != 0 || wf.JWS.ValidStructure || wf.MaskHits != [ragel.WireFormatMaxMasks][2]uint64{} {
						t.Fatalf("missed wire facts on track %v for %.60q", tr, s)
					}
				}
				full, ok := httpPathNameSpec.EvalOn(out, v)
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
				fast, ok := coldPathSpec(mask, false, false).EvalOn(out, v)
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
func checkColdProjection(t *testing.T, out ragel.RegionOutput, tr ragel.TrackKind, st *ragel.StreamStats, v ragel.ViewSpec, m *[4]uint64, s string, view []byte) {
	t.Helper()
	n := out.Meta().Length(tr)
	full := vecplan.SelectionText(true).Start(nil)
	if full.Feed(view, true, nil) != 0 || outSelectionSyntax(out, tr) != uint8(full.Forms&7) {
		t.Fatalf("selection mismatch on %v for %.60q", tr, s)
	}
	f := displayText.Start(nil)
	if f.Feed(view, true, nil) != 0 {
		t.Fatal("reference display")
	}
	if got, ok := displayClasses.Capture(out.Literals(tr)); !ok || got.Classes != f.Classes || got.Bytes != f.Bytes {
		t.Fatal("display class mismatch", got, f.Classes, ok)
	}
	brand := clientBrandList.Start(nil)
	if brand.Feed(view, true, nil) != 0 {
		t.Fatal("reference brand")
	}
	if got, ok := brandClasses.Capture(out.Literals(tr)); !ok || got.Classes != brand.Classes || got.Forms != brand.Forms || got.Bytes != brand.Bytes {
		t.Fatal("brand mismatch", got, brand.Classes, brand.Forms, ok)
	}
	if outDisplayField(out, tr, m, false) {
		if f.Classes&(textBinary|textScheme|textRepeated) != 0 ||
			f.Bytes >= 4 && f.Classes&textEnvelope != 0 || f.Bytes >= 6 && f.Classes&textCommand != 0 ||
			maskHas(m, '.') && f.Classes&textKeyPart != 0 {
			t.Fatalf("missed display veto on %v for %.60q", tr, s)
		}
	}
	reader := fieldRecordPlans[1].Read(view)
	var value ragel.RecordString
	for reader.Next(&value) {
	}
	r, ok := recordForms.Capture(out.Facts(), v)
	if !ok || r.AcceptedProfiles != reader.AcceptedProfiles() {
		t.Fatalf("record subscription mismatch track=%v width=%d", tr, len(view))
	}
	if r.AcceptedProfiles != 0 && !possibleRecordForm(st, tr == ragel.TrackDecoded) {
		t.Fatalf("missed record on %v for %.60q", tr, s)
	}
	v.MaxBytes = 16384
	union, ok := out.RescanViews().MatchViewMask(v, fieldWireGateMask)
	if actual, bound := out.Literals(tr).Mask(fieldWireGateMask); !bound || ok && actual != union {
		t.Fatalf("record terms track=%v known=%t %x != %x", tr, bound, actual, union)
	}
	for bit, plan := range []*ragel.LiteralMask{fieldContainers.KeyJavaDanger, fieldContainers.KeyJavaBenign, fieldContainers.KeyDotNetDanger, fieldContainers.KeyDotNetBenign} {
		hit, _ := out.RescanViews().MatchViewMask(v, plan)
		if (hit[0] != 0) != (union[0]&(1<<bit) != 0) {
			t.Fatalf("key mask %d mismatch on %v for %.60q", bit, tr, s)
		}
	}
	if f, _ := out.RescanViews().MatchViewMask(v, fieldContainers.ProtoFactoryMask); (f[0]&1 != 0) != (union[0]&(1<<wfGateProto0) != 0) ||
		(f[0]&2 != 0) != (union[0]&(1<<wfGateProto1) != 0) || (f[0] != 0 && !possibleWireFactory(out, tr, n)) {
		t.Fatalf("factory mismatch on %v for %.60q", tr, s)
	}
	if f, _ := out.RescanViews().MatchViewMask(v, fieldContainers.ExprMask); (f[0]&2 != 0) != (union[0]&(1<<wfGateYAMLExpr1) != 0) || f[0]&2 != 0 && !possibleWireExpression(out, tr, n, m) {
		t.Fatalf("expression mismatch on %v for %.60q", tr, s)
	}
}

func TestColdGateLosslessScalarFoldAndJSONAndPath(t *testing.T) {
	// 1. Exhaustively verify scalarFoldAllowedLeadMask3 covers EVERY Unicode rune
	// accepted by scalarFoldPlan.Apply (0 false negatives across 0x80..0x10ffff).
	var outBuf [16]byte
	var inBuf [8]byte
	for r := rune(0x80); r <= 0x10ffff; r++ {
		if r >= 0xd800 && r <= 0xdfff {
			continue
		}
		n := 0
		inBuf[n] = 'a'
		n++
		for _, b := range []byte(string(r)) {
			inBuf[n] = b
			n++
		}
		inBuf[n] = 'b'
		n++
		fr := scalarFoldPlan.Apply(outBuf[:], inBuf[:n], nil)
		if fr.Status == 0 {
			lead := inBuf[1]
			if lead < 0xc0 || scalarFoldAllowedLeadMask3&(uint64(1)<<(lead-192)) == 0 {
				t.Fatalf("scalarFoldAllowedLeadMask3 missed accepted rune U+%04X (lead 0x%02x)", r, lead)
			}
		}
	}

	// 2. Verify possibleStructuredJSON and possibleColdPath never miss any hit on tricky shapes.
	rs, err := getRulesEngine().prog.NewRegionScanner()
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	opts := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
	cases := []string{
		`{"host":"api.example.com","version":"1.2.3"}`,
		`"shell.php"`,
		`a.jpg";filename="b.php`,
		`["alpha","beta","gamma"]`,
		`[1,2,3,4,5]`,
		`["content-length",-1]`,
		`[["x",1],["x",2]]`,
		`[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]`,
		`{{{{{{{{{{{{{{{{{{{{{{{{`,
		`{not-quoted-json-longer-than-24-bytes}`,
		"\xef\xbd\x9b\"alg\":\"none\",\"sub\":\"1\"\xef\xbd\x9d",
		"\xef\xbb\xbfhello.txt",
		"用户提交的中文内容不会触发折叠",
		`C:\Users\alice\docs\report.txt`,
	}
	for _, s := range cases {
		if err := rs.BeginOptionsOutputs(0, opts, ragel.RegionLimits{}, func(out ragel.RegionOutput) {
			st := out.BorrowStats()
			if st == nil {
				t.Fatalf("missing stats for %q", s)
			}
			v := ragel.ViewSpec{Kind: ragel.ViewRaw, MaxBytes: maxProofBytes}
			if !possibleStructuredJSON(out, ragel.TrackRaw, &st.RawByteMask, st, &st.RawTrim, false) {
				if jf, ok := out.EvalJSONStructure(v, httpJSONStructureSpec); ok {
					if jf.RuleHits != 0 || jf.TupleNegInt || jf.TupleKeyIntDiff || jf.DepthExceeded ||
						jf.NegIntRoleMask&vecplan.KeyContentLength != 0 || jf.DupIntDiffRoleMask&vecplan.KeyContentLength != 0 ||
						jf.DupValClassDiffRoleMask&(vecplan.KeyRole|vecplan.KeyAdmin|vecplan.KeyAction|vecplan.KeyScope|vecplan.KeyPerm) != 0 {
						t.Fatalf("possibleStructuredJSON missed hit on %q: %+v", s, jf)
					}
				}
			}
			if st.RawByteMask[0]&(1<<' '|1<<'&'|1<<'?') == 0 && !possibleColdPath(out, ragel.TrackRaw, st, &st.RawByteMask, &st.RawTrim) {
				if ff, ok := httpPathNameSpec.EvalOn(out, v); ok {
					if (ff.HasSubExpr && ff.SubExprWordBits != 0) || isUploadFilenameAttackLoc(ff, false, false) {
						t.Fatalf("possibleColdPath missed hit on %q: %+v", s, ff)
					}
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
	}
}

// The negative proof requires both passive dictionaries on this track.
// A missing projection falls through to the complete view matcher.
func possibleWireFactory(out ragel.RegionOutput, tr ragel.TrackKind, n int) bool {
	if n < 10 || n > 16384 {
		return false
	}
	if cg, ok := outColdGateBits(out, tr); !ok || cg&(1<<cgBitFactoryTail) != 0 {
		return true
	}
	lex, ok := out.Literals(tr).Mask(fieldLexMask)
	return !ok || lex[0]&(1<<lexObjTmplDanger) != 0
}

// Only bit 1 is consumed outside the container plan. Every such term
// starts with an observed expression opener or a backslash escape.
func possibleWireExpression(out ragel.RegionOutput, tr ragel.TrackKind, n int, m *[4]uint64) bool {
	if n < 5 || n > 16384 {
		return false
	}
	if maskHas(m, '\\') && maskHas(m, '2') && maskHas(m, '4') && (maskLetter(m, 'x') || maskLetter(m, 'u')) {
		return true
	}
	if !maskHas(m, ':') && !maskHas(m, '.') {
		return false
	}
	lex, ok := out.Literals(tr).Mask(fieldLexMask)
	return !ok || lex[0]&(1<<lexScalarTmplDanger) != 0
}
