package secvec

import (
	"strings"
	"testing"
)

func TestFieldInterruptionAcrossSegments(t *testing.T) {
	m, err := DefaultPayloadModel()
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{1024, 4095, 8192, 32768} {
		prefix := strings.Repeat("x", size)
		for _, suffix := range []string{"; pwd", "' or 'a'='b' -- " + prefix} {
			raw := []byte(prefix + suffix)
			p, start, end := fieldInterruption(raw)
			if p.family == "" || start != size || end != len(raw) && end != len(raw)-size-1 {
				t.Fatalf("size %d: %v [%d,%d)", size, p, start, end)
			}
			base, err := m.DetectPayload(raw)
			if err != nil || !base.Alert || base.Family != p.family || base.ScannedBytes != len(raw) {
				t.Errorf("size %d family %s: alert %t family %s err %v", size, p.family, base.Alert, base.Family, err)
				continue
			}
			if ev := base.Evidence; base.Source == PayloadFromBehavior && (ev.ByteStart != start || ev.ByteEnd != end || ev.Decoded || !ev.Localized || ev.Index >= base.Segments) {
				t.Errorf("size %d: wrong attribution %+v", size, ev)
			}
			observed, err := m.DetectPayloadWithContent(raw, ContentCompact, func(int, ContentProfile) {})
			if err != nil || observed.Alert != base.Alert || observed.Evidence != base.Evidence || observed.Family != base.Family {
				t.Errorf("different result at size %d: %v / %v", size, base.Evidence, observed.Evidence)
			}
		}
	}
}

func TestFieldInterruptionRequiresBoundaries(t *testing.T) {
	prefix := strings.Repeat("z", 16384)
	for _, s := range []string{prefix + "; pwd" + prefix, prefix + "; pwd more", prefix + "; pwd\x00", prefix + "; pwd\ntext", prefix + "\n; pwd", prefix + "' or 'a'='b' -- tail\nnext", prefix + "' or 'a'='b' --attached", prefix + "' or 'a'='b -- tail", strings.Repeat("sku", 250) + ";id", "intro " + prefix + "; pwd"} {
		if p, _, _ := fieldInterruption([]byte(s)); p.family != "" {
			t.Errorf("accepted ambiguous suffix ending %q", s[len(s)-20:])
		}
	}
}

func TestPaddedNumericField(t *testing.T) {
	prefix := strings.Repeat("z", 4096) + " \t"
	for _, op := range []string{"=", "<>", "!="} {
		raw := []byte(prefix + "' AND 8" + op + "19 -- footer")
		p, start, end := fieldInterruption(raw)
		if p.family != ClassSQLi || start != len(prefix) || end != len(raw)-len(" footer") {
			t.Errorf("unbound range %d..%d for %s", start, end, op)
		}
	}
	for _, tail := range []string{"\n' AND 8=9 -- ", "' OR 'a'='2 -- ", "' AND 8=9", "' OR 9=12 -- end\nmore"} {
		if p, _, _ := fieldInterruption([]byte(prefix + tail)); p.family != "" {
			t.Errorf("unclosed or separate text %q", tail)
		}
	}
}
