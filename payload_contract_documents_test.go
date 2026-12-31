package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/morpheme"
	"github.com/yaklang/secvec/vecplan"
)

func readContractDocument(t testing.TB, raw []byte) DocumentRoles {
	t.Helper()
	p, err := DocumentRoleColumns()
	if err != nil {
		t.Fatal(err)
	}
	reader := p.Reader()
	vecplan.SectionLayout().AppendObserved(raw, defaultTargetSegmentBytes, nil, reader, 0)
	facts := reader.Result()
	if facts.Width != len(raw) || facts.Status != 0 {
		t.Fatalf("document commitment width=%d/%d status=%v", facts.Width, len(raw), facts.Status)
	}
	return ProjectDocumentRoles(&facts)
}

func contractDocumentPlan(t testing.TB, spec morpheme.DocumentSpec) *morpheme.DocumentPlan {
	t.Helper()
	p, err := morpheme.CompileDocumentPlan(vecplan.SectionLayout(), spec)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func contractCSV(t testing.TB) func([]byte) bool {
	t.Helper()
	p, err := DocumentRoleColumns()
	if err != nil {
		t.Fatal(err)
	}
	reader := p.Reader()
	return func(raw []byte) bool {
		vecplan.SectionLayout().AppendObserved(raw, defaultTargetSegmentBytes, nil, reader, 0)
		f := reader.Result()
		if f.Width != len(raw) || f.Status != 0 {
			t.Fatalf("table delivery width=%d status=%v", f.Width, f.Status)
		}
		return ProjectDocumentRoles(&f).Tabular()
	}
}
