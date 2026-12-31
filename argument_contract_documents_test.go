package secvec

import (
	"testing"

	"github.com/yaklang/minirehs/ragel"
	"github.com/yaklang/secvec/vecplan"
)

func argumentDocument(t testing.TB, directory bool, input []byte) ragel.OperandSummary {
	t.Helper()
	p, err := vecplan.ArgumentDocument(directory)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := p.NewReader()
	if err != nil {
		t.Fatal(err)
	}
	reader.Push(input)
	return reader.Finish()
}

func argumentQueryRecord(t testing.TB, input []byte) (guarded, ordinary bool) {
	t.Helper()
	facts := argumentDocument(t, false, input)
	r := vecplan.QueryRecord(&facts)
	return r.Verified(true), r.Verified(false)
}
func argumentDirectoryRecord(t testing.TB, input []byte) bool {
	t.Helper()
	facts := argumentDocument(t, true, input)
	return vecplan.DirectoryRecord(&facts)
}
