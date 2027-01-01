//go:build minirehs_regions

package secvec

import (
	"testing"
)

func TestHTTPFilterLocalEvidence(t *testing.T) {
	f, e := DefaultHTTPFilter()
	if e != nil {
		t.Fatal(e)
	}
	var a, b httpValueSlot
	a.vector[DimPrimCmdShellMeta], a.vector[Dim2xSubCMDiUnix] = 1, 1
	b.vector[DimValueNewQuotes], b.vector[DimValueNewBrackets], b.vector[DimValueNewOperators] = 1, 1, 1
	if f.recovery(&a.vector) != nil || f.recovery(&b.vector) != nil {
		t.Fatal("unpaired evidence promoted")
	}
	a.vector[DimValueNewQuotes], a.vector[DimValueNewBrackets], a.vector[DimValueNewOperators] = 1, 1, 1
	if f.recovery(&a.vector) != &f.decision {
		t.Fatal("missed same-field corroboration")
	}
	a = httpValueSlot{}
	a.vector[Dim2xSubOpenRedirect] = 1
	if keep, cut := f.confirmation(&a, true); keep || cut != nil {
		t.Fatal("unconfirmed redirect")
	}
	a.bare, a.obfuscated = true, true
	if keep, _ := f.confirmation(&a, true); !keep {
		t.Fatal("lost corroborated redirect")
	}
	a = httpValueSlot{}
	a.vector[DimPrimCmdShellMeta] = 1
	for _, d := range []int{Dim2xSubURLAuthorityRisk, Dim2xSubOpenRedirect} {
		a.vector[d] = .8
		if keep, _ := f.confirmation(&a, true); !keep {
			t.Fatal("network cue masked execution")
		}
		a.vector[d] = 0
	}
	a = httpValueSlot{}
	a.vector[DimPrimXSSEventProto], a.vector[DimValueNewOperators], a.vector[DimValueNewBrackets] = 1, 1, 1
	if _, cut := f.confirmation(&a, true); cut != &f.high {
		t.Fatal("protocol-only cue accepted at weak cut")
	}
	a.eventAttr = true
	if _, cut := f.confirmation(&a, true); cut != &f.weak {
		t.Fatal("event attribute evidence lost")
	}
}
