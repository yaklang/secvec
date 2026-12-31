package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

// Exercise the full projection even on the fast path. A zero chain
// count alone says nothing about stand-alone indicators or the
// document flags used by downstream suppression.
func FuzzEmptyPrimitiveProjection(f *testing.F) {
	for _, s := range []string{"ordinary text", "middle%20section", "alpha,beta,gamma", "a%2Fb%3Fx%3D1", "https://docs.example.test/", "..", "[Service]\nKey=value", "no rules", "abc%20%20%20%20%20", "日本語", "a%2Fb", "one\x00\x00\x01", "%26%26", "a.b.", "abcd[0]=1", "x%3Cem%3Es%3C%2Fem%3E", "/*abc*/", "a\nb\n"} {
		f.Add([]byte(s))
	}
	p, err := standaloneActions()
	if err != nil {
		f.Fatal(err)
	}
	program, _ := declaredPayload()
	sc, err := program.NewScratch()
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() {
		if err := sc.Close(); err != nil {
			f.Error(err)
		}
	})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) == 0 || len(b) > 4096 {
			return
		}
		opts := ragel.StreamOptions{EnableInlineDecode: true, MaxDecodeBytes: summaryDecodeBytes, EnableBase64Peek: true, CollectMorphology: true, RoleLUT: &syntaxRoleLUT, EnableWindowEntropy: true, EnableSketch12: true}
		column := scanTestColumn(t, program, b, opts, sc)
		st, acts := column.Statistics(), column.Results()
		span := SegmentSpan{End: len(b)}
		sum, _ := p.inputs(&st, acts).summarize(span, 0, false, column.Coordinates())
		if !sum.zeroChainHits {
			return
		}
		decoded := st.HasDecoded && st.NormLen > 0
		arithmetic := acts.Slot(ragel.TrackRaw, p.slots.arithProbeScore)
		tr := ragel.TrackRaw
		if decoded {
			tr = ragel.TrackDecoded
			arithmetic = max(arithmetic, acts.Slot(tr, p.slots.arithProbeScore))
		}
		magic := acts.AnyFlag(p.flags.javaSerMagic)
		arith := float32(arithmetic) / 100
		var chains [64]float32
		var bigrams [ragel.MaxCategories][ragel.MaxCategories]uint16
		for _, profile := range [...]SensitivityProfile{SensitivityBalanced, SensitivityCodeAndDocSafe, SensitivityStrict} {
			var col coordinateFacts
			sum, v := projectTestColumn(t, &col, column, span, profile)
			pi := primitiveInput{forms: p.numbers.forms, stats: &col.stats, cv: &col.canonical, flags: &p.flags, regs: &p.regs, ids: &p.ids, independent: &p.independent, actions: col.actions.Scalars(), docTerms: col.terms}
			if pi.independentPrimitive(&v, arith, magic, decoded) {
				continue
			}
			expected := v
			act := pi.projectPrimitives(&expected, &sum, profile, &chains, &bigrams, pi.forms.Project(&pi.actions, tr)&textShapeMask, tr, arith, magic, false, false)
			if act != (primitiveFacts{}) || v != expected {
				t.Fatalf("missing signal on track %d, profile %d, bytes %d", tr, profile, len(b))
			}
		}
	})
}

// Independent byte reference for passive grammar equivalence.
var multipartActiveHeadersTerms = compileTerms(
	"set-cookie:", "location:", "http/1.1 ", "http/1.0 ", "access-control-allow-origin:",
	"x-xss-protection:", "refresh:",
)

func isWellFormedMultipartPayloadBlock(b []byte) bool {
	s := trimASCIISpaceBytes(b)
	if len(s) < 32 || s[0] != '-' || s[1] != '-' {
		return false
	}
	if !containsMIMEFoldASCII(s, "content-disposition:") || !containsMIMEFoldASCII(s, "form-data") {
		return false
	}
	if multipartActiveHeadersTerms.ContainsAny(s) {
		return false
	}
	return true
}

var doctypeEmbeddedTerms = compileTerms("<!entity", "xi:include", "file:", "gopher:", "php:", "expect:", "jar:", "netdoc:")

func isCleanPublicDOCTYPE(b []byte) bool {
	if !containsMIMEFoldASCII(b, "<!doctype") || !containsMIMEFoldASCII(b, `public "-//`) {
		return false
	}
	if doctypeEmbeddedTerms.ContainsAny(b) {
		return false
	}
	return true
}
