package fielddecision

import "testing"

func TestScalarPartsDetached(t *testing.T) {
	f := PartSummary{Complete: true, PairsOK: true, WordsOK: true, NotLoopback: true, Plain: true, Joined: true, ViewWidth: 5}
	first := Part{End: 2, RawEnd: 2, Digits: true, Digit: true, Small: true, Number: 15}
	last := Part{Start: 3, End: 5, RawStart: 3, RawEnd: 5, Dot: true, Final: true, Digits: true, Digit: true, Small: true, Number: 16}
	x := StartParts(5).Add(first).Add(last)
	if k, ok := x.Joined(f, ScalarRole{NumericOrVersion: true}); !ok || k != ScalarDotted {
		t.Fatal("fraction")
	}
	if _, ok := x.Joined(f, ScalarRole{NumericOrVersion: true, Destination: true}); ok {
		t.Fatal("ignored destination role")
	}
	f.Complete = false
	if a, b := x.Candidates(f); a || b {
		t.Fatal("committed incomplete facts")
	}
	f = PartSummary{Complete: true, PairsOK: true, WordsOK: true, ViewWidth: 5, WireList: true, Comma: true}
	last.Dot = false
	last.RawStart, last.RawEnd = 5, 7
	x = StartParts(7).Add(first).Add(last)
	if a, b := x.Candidates(f); a || b {
		t.Fatal("escaped separator admitted without permission")
	}
	f.PermitEscapes = true
	if a, b := x.Candidates(f); a || !b {
		t.Fatal("escaped list")
	}
	last.RawEnd++
	if a, b := StartParts(8).Add(first).Add(last).Candidates(f); a || b {
		t.Fatal("escape within word")
	}
}
