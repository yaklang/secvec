package fielddecision

import "testing"

func TestRecordValueFacts(t *testing.T) {
	both := Record{Known: true, Layer: 1, Octets: Line | Trailer | NewLine, Classes: VersionName | ContainerName}
	if RecordDecision(both, false, false) != EscapedLine {
		t.Fatal("order changed")
	}
	both.Octets |= StartsWithLine
	if RecordDecision(both, false, false) != HessianContainer {
		t.Fatal("head guard ignored")
	}
	both.Known = false
	if RecordDecision(both, true, true) != Unobserved {
		t.Fatal("uncommitted facts")
	}
	both = Record{Known: true, Classes: ObjectStart | ObjectEnd | QuotedToken | ObjectType | CommandKey | IDWord}
	if RecordDecision(both, true, false) != NestedObject || RecordDecision(both, false, true) != NestedToken {
		t.Fatal("span substituted for independent evidence")
	}
	both.Classes &^= IDWord
	if RecordDecision(both, false, false) != NoRecord {
		t.Fatal("partial evidence")
	}
	both = Record{Known: true, Layer: 2, Octets: StartsWithFrame | VersionByte | FrameTerm, OctetLength: 11}
	if RecordDecision(both, false, false) != NoRecord {
		t.Fatal("short frame")
	}
	both.OctetLength++
	if RecordDecision(both, false, false) != EscapedFrame {
		t.Fatal("complete frame")
	}
}
