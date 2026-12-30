package secvec_tests

import (
	"strings"
	"testing"

	"github.com/yaklang/secvec/plans"
)

func TestRecordHTTPFileChunkFraming(t *testing.T) {
	const raw = "3\r\nMay\r\n2\r\n 1\r\n0\r\n\r\n"
	var tmp [1024]byte
	got, ok := plans.ReadRecordChunks([]byte(raw), tmp[:0])
	if !ok || string(got) != "May 1" {
		t.Fatalf("%q %v", got, ok)
	}
	for i := 0; i < len(raw); i++ {
		if _, ok := plans.ReadRecordChunks([]byte(raw[:i]), tmp[:0]); ok {
			t.Errorf("accepted truncated record at %d", i)
		}
	}
	for _, v := range []struct {
		s  string
		ok bool
	}{
		{"0\r\n\r\n", true}, {"0000\r\n\r\n", true}, {"00000\r\n\r\n", false},
		{strings.ReplaceAll(raw, "\r\n", "\n"), false},
		{"200\r\n" + strings.Repeat("m", 512) + "\r\n0\r\n\r\n", true},
		{"201\r\n" + strings.Repeat("m", 513) + "\r\n0\r\n\r\n", false},
	} {
		if _, ok := plans.ReadRecordChunks([]byte(v.s), tmp[:0]); ok != v.ok {
			t.Errorf("length %d accepted=%t", len(v.s), ok)
		}
	}

	// A live body can expose a useful prefix. A record is atomic, even
	// when a valid prefix exactly fills the destination.
	row := "200\r\n" + strings.Repeat("m", 512) + "\r\n"
	exact := row + row + "0\r\n\r\n"
	full, ok := plans.ReadRecordChunks([]byte(exact), tmp[:0])
	if !ok || len(full) != len(tmp) || &full[0] != &tmp[0] || string(full) != strings.Repeat("m", len(tmp)) {
		t.Fatalf("record budget: ok=%t decoded=%d", ok, len(full))
	}
	for i, wire := range []string{exact + "tail", row + row + "1\r\nx\r\n0\r\n\r\n", "2\r\nhi\r\n0\r\nNote: two\r\n\r\n", "2;name=foo\r\nhi\r\n0\r\n\r\n", "2\r\nhi\r\n0\r\n"} {
		if prefix, accepted := plans.ReadRecordChunks([]byte(wire), tmp[:0]); accepted || prefix != nil {
			t.Errorf("record %d: accepted=%t prefix=%d", i, accepted, len(prefix))
		}
	}
}
