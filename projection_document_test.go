package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDocumentProjectionGrammar(t *testing.T) {
	e := getRulesEngine()
	var samples []string
	for _, prefix := range []string{"", " ", "\t\r\n", "\v", "\f", "-", "\r\n\t", "a", strings.Repeat(" ", 513)} {
		for _, tail := range []string{"", "    ", "\v", "\f", "\r\n", strings.Repeat(" ", 40), "\r\nlocation: here"} {
			for _, s := range []string{"--Content-Disposition:Form-Data", "-Content-Disposition:form-data", "--FORM-DATA Content-Disposition:", "--form-data:CONTENT-DISPOSITION:", "--content-disposition:", "--form-data"} {
				for n := 0; n <= 3; n++ {
					samples = append(samples, prefix+s+strings.Repeat("e", n)+tail)
				}
			}
		}
	}
	for _, q := range []string{"", "public \"-//", "PUBLIC \"-//", "public  \"-//", "public '-//"} {
		for _, middle := range []string{"", " xi:include ", " <!ENTITY ", "file:", "text"} {
			samples = append(samples, "<!DOCTYPE example "+q+middle+">")
		}
	}
	for _, p := range []*ragel.Program{e.prog, e.prog.PureGoView()} {
		sc, err := p.NewScratch()
		if err != nil {
			t.Fatal(err)
		}
		defer sc.Close()
		opt := ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true}
		for i, s := range samples {
			b := []byte(s)
			if _, err = p.ScanStream(b, 0, opt, sc); err != nil {
				t.Fatal(err)
			}
			facts := e.primitiveInput(&embedWorkspace{sc: sc})
			if _, ok := facts.rawTerms.Mask(projectionDocumentTerms.LiteralMask); !ok {
				t.Fatalf("sample %d has no projection", i)
			}
			got := facts.documents()
			want := projectionDocument{multipart: isWellFormedMultipartPayloadBlock(b), publicType: isCleanPublicDOCTYPE(b)}
			if got != want {
				t.Fatalf("sample %d (width %d) got %+v want %+v", i, len(s), got, want)
			}
		}
	}
}
