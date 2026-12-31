package secvec

import (
	"strings"
	"testing"

	"github.com/yaklang/minirehs/ragel"
)

func TestDocumentProjectionGrammar(t *testing.T) {
	_, ids := declaredPayload()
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
	for _, portable := range []bool{false, true} {
		reader := contractActions(t, portable, ragel.StreamOptions{CollectMorphology: true, EnableInlineDecode: true})
		for i, s := range samples {
			b := []byte(s)
			contractScan(t, reader, b, func(a ragel.FlowActions) {
				acts := a.Results()
				facts := primitiveInput{actions: acts.Scalars(), flags: &ids.flags, docTerms: documentOperandsFrom(a.Literals(ragel.TrackRaw))}
				if !facts.docTerms.available {
					t.Fatalf("sample %d has no projection", i)
				}
				got := facts.documents()
				want := projectionDocument{multipart: isWellFormedMultipartPayloadBlock(b), publicType: isCleanPublicDOCTYPE(b)}
				if got != want {
					t.Fatalf("sample %d (width %d) got %+v want %+v", i, len(s), got, want)
				}
			})
		}
	}
}
